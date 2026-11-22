package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hybrid Sing-box v1.14.4 Layer-2 WireGuard Exit Tunnel Manager (ProtonVPN / Custom WireGuard).
 *
 * Implements a Dual-Mode Chaining Architecture with strict end-to-end exit IP verification:
 *  - Mode 1 (Internal Local Proxy Chain): Chains `proton-out` (`"type": "wireguard"`, `"mtu": 1120`)
 *    over Layer-1 `libaether.so`'s active local SOCKS5 proxy (`"aether-socks-out"` on `127.0.0.1:1819`
 *    using native SOCKS5 `UDP ASSOCIATE`).
 *  - Mode 2 (Wire-to-Wire Sing-box Fallback with Same-5-Tuple GFW Noise Relay): If Mode 1 does not
 *    complete handshake within 7s, automatically launches `LocalWarpUdpRelay` (injecting GFW UDP
 *    noise on the exact same 5-tuple socket to the strictly validated Cloudflare WARP endpoint
 *    discovered by Layer-1 `libaether.so`) and chains `proton-out` (`"detour": "warp-out"`, `"mtu": 1120`)
 *    inside `warp-out` (`"mtu": 1280`).
 *  - Enforces `"strategy": "ipv4_only"` and TCP DNS (`tcp://1.1.1.1` detoured through `proton-out`)
 *    to prevent UDP DNS drops, DNS leaks, and IPv6 `no route to host` errors.
 */
class WireGuardExitTunnel(
    private val config: CustomWireGuardConfig,
    private val binaryPath: String? = null,
    private val workingDir: String? = null,
    private val primarySocksHost: String = "127.0.0.1",
    private val primarySocksPort: Int = 2021,
    val localListenPort: Int = 10805,
    private val protectDatagramSocket: ((DatagramSocket) -> Boolean)? = null
) {
    private val isRunning = AtomicBoolean(false)
    private var process: Process? = null
    private var logThread: Thread? = null
    private var configFile: File? = null
    private var warpUdpRelay: LocalWarpUdpRelay? = null

    @Volatile
    var verifiedExitIp: String? = null
        private set

    @Volatile
    var lastErrorMessage: String? = null
        private set

    data class WarpIdentity(
        val deviceId: String,
        val accessToken: String,
        val endpoint: String,
        val port: Int,
        val ipv4: String,
        val ipv6: String,
        val privateKey: String,
        val publicKey: String,
        val clientId: String,
        val reserved: List<Int>
    )

    private data class ExitProbeResult(
        val ip: String,
        val country: String
    )

    /**
     * Local same-socket UDP relay that injects anti-DPI GFW noise packets on the exact same
     * 5-tuple UDP socket 15ms before forwarding Sing-box's 148-byte WireGuard Type-1 Handshake
     * Initiation packet to the verified Cloudflare WARP endpoint.
     */
    private inner class LocalWarpUdpRelay(
        private val remoteHost: String,
        private val remotePort: Int
    ) {
        private val active = AtomicBoolean(true)
        private val localSock = DatagramSocket(InetSocketAddress("127.0.0.1", 0)).apply {
            soTimeout = 0
            receiveBufferSize = 512 * 1024
            sendBufferSize = 512 * 1024
        }
        private val remoteSock = DatagramSocket().apply {
            soTimeout = 0
            receiveBufferSize = 512 * 1024
            sendBufferSize = 512 * 1024
            runCatching { protectDatagramSocket?.invoke(this) }
        }
        private val remoteAddr = InetSocketAddress(remoteHost, remotePort)
        private val rng = SecureRandom()
        @Volatile private var clientAddr: InetSocketAddress? = null
        @Volatile private var lastNoiseTimeMs: Long = 0L

        val listenPort: Int get() = localSock.localPort

        fun start() {
            Thread({
                val buf = ByteArray(2048)
                while (active.get() && !localSock.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        localSock.receive(pkt)
                        val len = pkt.length
                        if (len <= 0) continue
                        clientAddr = InetSocketAddress(pkt.address, pkt.port)

                        // Detect WireGuard Type-1 Handshake Initiation (148 bytes, byte[0] == 1)
                        val isWgHandshakeInit = (len in 148..180) && (buf[0].toInt() == 1)
                        val now = System.currentTimeMillis()
                        if (isWgHandshakeInit && (now - lastNoiseTimeMs > 600L)) {
                            lastNoiseTimeMs = now
                            sendGfwNoiseBurst()
                            runCatching { Thread.sleep(15) }
                        }

                        val outPkt = DatagramPacket(buf, 0, len, remoteAddr)
                        remoteSock.send(outPkt)
                    } catch (_: Exception) {
                        if (!active.get()) break
                    }
                }
            }, "LocalWarpUdpRelay-Tx").apply { isDaemon = true; start() }

            Thread({
                val buf = ByteArray(2048)
                while (active.get() && !remoteSock.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        remoteSock.receive(pkt)
                        val dst = clientAddr ?: continue
                        val inPkt = DatagramPacket(buf, 0, pkt.length, dst)
                        localSock.send(inPkt)
                    } catch (_: Exception) {
                        if (!active.get()) break
                    }
                }
            }, "LocalWarpUdpRelay-Rx").apply { isDaemon = true; start() }
        }

        private fun sendGfwNoiseBurst() {
            runCatching {
                repeat(4) { idx ->
                    val noiseLen = 36 + rng.nextInt(52)
                    val noise = ByteArray(noiseLen)
                    rng.nextBytes(noise)
                    // Ensure byte[0] is not 1..4 so Cloudflare's WireGuard parser safely drops the noise packet
                    // while the ISP DPI state machine opens the 5-tuple UDP flow
                    noise[0] = (0x80 or (idx + 1)).toByte()
                    remoteSock.send(DatagramPacket(noise, noise.size, remoteAddr))
                    if (idx < 3) Thread.sleep(4)
                }
            }
        }

        fun close() {
            active.set(false)
            runCatching { localSock.close() }
            runCatching { remoteSock.close() }
        }
    }

    fun activePort(): Int = localListenPort

    @Synchronized
    fun start(): Boolean {
        if (isRunning.get() && isHealthy()) return true
        stopInternal()
        isRunning.set(true)
        verifiedExitIp = null
        lastErrorMessage = null

        if (!config.isValid()) {
            lastErrorMessage = "Invalid WireGuard config: Endpoint, PrivateKey or PublicKey is missing"
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            isRunning.set(false)
            return false
        }

        return try {
            val workDirStr = workingDir ?: runCatching {
                val home = System.getProperty("user.home") ?: "."
                val dir = File(home, ".aether")
                dir.mkdirs()
                dir.absolutePath
            }.getOrDefault(".")
            val workDir = File(workDirStr).apply { mkdirs() }

            val singBoxBin = binaryPath?.takeIf { File(it).exists() } ?: findSingBoxBinary()
            if (singBoxBin == null) {
                lastErrorMessage = "Sing-box binary (v1.14.4) not found"
                LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                stopInternal()
                return false
            }

            val rawEndpoint = config.endpoint.trim()
            val endpointHostRaw = if (rawEndpoint.startsWith("[")) {
                rawEndpoint.substringAfter('[').substringBefore(']')
            } else {
                rawEndpoint.substringBeforeLast(':')
            }.trim()
            val configuredPort = rawEndpoint.substringAfterLast(':', "51820").trim().toIntOrNull() ?: 51820
            val endpointHost = resolveEndpointHostIfNeeded(endpointHostRaw)
            val v4 = config.addressV4.substringBefore('/').trim().ifBlank { "10.2.0.2" }
            val v6 = config.addressV6.substringBefore('/').trim()

            val candidatePorts = listOf(configuredPort, 443, 51820, 88, 4500, 53).distinct()

            // =========================================================================
            // STAGE 1: Internal Proxy Chaining (Layer-1 libaether.so SOCKS5 127.0.0.1:1819 -> Sing-box proton-out)
            // =========================================================================
            if (isPortListening(primarySocksHost, primarySocksPort)) {
                for (tryPort in candidatePorts.take(2)) {
                    LogRepository.i(
                        "[WgExit] Stage 1: Chaining ProtonVPN ($endpointHost:$tryPort, MTU=$INNER_WG_SAFE_MTU) via Layer-1 internal SOCKS5 proxy ($primarySocksHost:$primarySocksPort)...",
                        "WgExit"
                    )
                    val proxyChainJson = buildSingBoxSocksDetourConfig(
                        listenPort = localListenPort,
                        socksHost = primarySocksHost,
                        socksPort = primarySocksPort,
                        endpointHost = endpointHost,
                        endpointPort = tryPort,
                        v4 = v4,
                        v6 = v6,
                        privateKey = config.privateKey.trim(),
                        publicKey = config.publicKey.trim(),
                        mtu = INNER_WG_SAFE_MTU
                    )
                    val stage1File = File(workDir, "singbox-wg-proxy.json")
                    stage1File.writeText(proxyChainJson)
                    configFile = stage1File

                    if (launchAndVerifySingBox(singBoxBin, stage1File, workDir, waitMs = 7_500L)) {
                        LogRepository.i(
                            "[WgExit] Stage 1 connected! ProtonVPN exit verified via internal proxy chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                            "WgExit"
                        )
                        return true
                    }
                }
                LogRepository.w(
                    "[WgExit] Stage 1 (SOCKS5 UDP associate chain) did not complete handshake; switching to Stage 2 (Sing-box Wire-to-Wire with GFW noise relay)...",
                    "WgExit"
                )
            }

            // =========================================================================
            // STAGE 2: Sing-box Wire-to-Wire (LocalWarpUdpRelay + warp-out MTU 1280 -> proton-out MTU 1120)
            // =========================================================================
            val warpIdentity = loadOrRegisterWarpIdentity(workDir, config.privateKey.trim())
            LogRepository.i(
                "[WgExit] Stage 2: Starting same-socket GFW noise relay to verified Cloudflare WARP edge ${warpIdentity.endpoint}:${warpIdentity.port}...",
                "WgExit"
            )
            val relay = LocalWarpUdpRelay(warpIdentity.endpoint, warpIdentity.port).also {
                it.start()
                warpUdpRelay = it
            }
            val relayedWarpIdentity = warpIdentity.copy(
                endpoint = "127.0.0.1",
                port = relay.listenPort
            )

            for (tryPort in candidatePorts.take(3)) {
                LogRepository.i(
                    "[WgExit] Stage 2: Chaining Sing-box warp-out (${warpIdentity.endpoint}:${warpIdentity.port} via relay:${relay.listenPort}, MTU=1280) -> proton-out ($endpointHost:$tryPort, MTU=$INNER_WG_SAFE_MTU)...",
                    "WgExit"
                )
                val w2wJson = buildSingBoxConfig(
                    listenPort = localListenPort,
                    endpointHost = endpointHost,
                    endpointPort = tryPort,
                    v4 = v4,
                    v6 = v6,
                    privateKey = config.privateKey.trim(),
                    publicKey = config.publicKey.trim(),
                    mtu = INNER_WG_SAFE_MTU,
                    warpIdentity = relayedWarpIdentity,
                    includeTunInbound = false,
                    includeKeepaliveField = false
                )
                val stage2File = File(workDir, "singbox-wg-w2w.json")
                stage2File.writeText(w2wJson)
                configFile = stage2File

                if (launchAndVerifySingBox(singBoxBin, stage2File, workDir, waitMs = 8_500L)) {
                    LogRepository.i(
                        "[WgExit] Stage 2 connected! ProtonVPN exit verified via Wire-to-Wire chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                        "WgExit"
                    )
                    return true
                }
            }

            lastErrorMessage = "ProtonVPN WireGuard Layer-2 handshake timed out across both Internal-Proxy and Wire-to-Wire modes ($endpointHost)"
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            stopInternal()
            false
        } catch (e: Exception) {
            lastErrorMessage = "Sing-box WireGuard exception: ${e.message}"
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            stopInternal()
            false
        }
    }

    private fun launchAndVerifySingBox(
        binPath: String,
        cfgFile: File,
        workDir: File,
        waitMs: Long
    ): Boolean {
        return try {
            stopChildProcessOnly()
            val pb = ProcessBuilder(listOf(binPath, "run", "-c", cfgFile.absolutePath))
            pb.directory(workDir)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            process = proc

            logThread = Thread({
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (proc.isAlive && reader.readLine().also { line = it } != null) {
                            val l = line ?: break
                            if (l.contains("ERROR", ignoreCase = true) || l.contains("FATAL", ignoreCase = true)) {
                                LogRepository.e("[sing-box] $l", "sing-box")
                            } else {
                                LogRepository.i("[sing-box] $l", "sing-box")
                            }
                        }
                    }
                } catch (_: Exception) {}
            }, "SingBox-WgExit-Logger").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + waitMs
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) return false
                if (isPortListening("127.0.0.1", localListenPort)) {
                    val probe = probeExitViaSocks(localListenPort)
                    if (probe != null && probe.ip.isNotBlank() && !probe.ip.startsWith("104.28.") && !probe.country.equals("IR", ignoreCase = true)) {
                        verifiedExitIp = probe.ip
                        if (probe.country.length == 2) {
                            runCatching {
                                IpInfoRepository.updateFromExitLine(probe.ip, probe.country, "ProtonWG")
                            }
                        }
                        return true
                    }
                }
                Thread.sleep(250)
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Generates Sing-box v1.14.4 config for Mode 1:
     * Layer-1 `libaether.so` SOCKS5 (`127.0.0.1:1819`) -> `aether-socks-out` -> `proton-out` (`mtu: 1120`).
     */
    fun buildSingBoxSocksDetourConfig(
        listenPort: Int,
        socksHost: String,
        socksPort: Int,
        endpointHost: String,
        endpointPort: Int,
        v4: String,
        v6: String,
        privateKey: String,
        publicKey: String,
        mtu: Int = INNER_WG_SAFE_MTU
    ): String {
        val cleanV4 = if (v4.contains('/')) v4 else "$v4/32"

        return """
        {
          "log": {
            "level": "info",
            "timestamp": true
          },
          "dns": {
            "servers": [
              {
                "tag": "dns-cf-tcp",
                "address": "tcp://1.1.1.1",
                "detour": "proton-out"
              },
              {
                "tag": "dns-google-tcp",
                "address": "tcp://8.8.8.8",
                "detour": "proton-out"
              }
            ],
            "final": "dns-cf-tcp",
            "strategy": "ipv4_only"
          },
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": $listenPort,
              "sniff": true
            },
            {
              "type": "http",
              "tag": "http-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": ${listenPort - 1},
              "sniff": true
            }
          ],
          "outbounds": [
            {
              "type": "socks",
              "tag": "aether-socks-out",
              "server": "$socksHost",
              "server_port": $socksPort,
              "version": "5"
            },
            {
              "type": "wireguard",
              "tag": "proton-out",
              "detour": "aether-socks-out",
              "server": "$endpointHost",
              "server_port": $endpointPort,
              "local_address": ["$cleanV4"],
              "private_key": "$privateKey",
              "peer_public_key": "$publicKey",
              "mtu": $mtu
            },
            {
              "type": "direct",
              "tag": "direct"
            }
          ],
          "route": {
            "final": "proton-out"
          }
        }
        """.trimIndent()
    }

    /**
     * Generates Sing-box v1.14.4 config for Mode 2 (Wire-to-Wire):
     * `warp-out` (`mtu: 1280`) -> `proton-out` (`detour: "warp-out"`, `mtu: 1120`).
     */
    fun buildSingBoxConfig(
        listenPort: Int,
        endpointHost: String,
        endpointPort: Int,
        v4: String,
        v6: String,
        privateKey: String,
        publicKey: String,
        mtu: Int = INNER_WG_SAFE_MTU,
        warpIdentity: WarpIdentity,
        includeTunInbound: Boolean = false,
        includeKeepaliveField: Boolean = false
    ): String {
        val cleanV4 = if (v4.contains('/')) v4 else "$v4/32"
        val keepaliveProp = if (includeKeepaliveField) ",\n              \"keepalive\": 25" else ""

        val tunInboundBlock = if (includeTunInbound) {
            """
            {
              "type": "tun",
              "tag": "tun-in",
              "interface_name": "aether-tun0",
              "inet4_address": "172.19.0.1/30",
              "mtu": 1120,
              "auto_route": true,
              "strict_route": true,
              "stack": "system",
              "sniff": true
            },
            """.trimIndent()
        } else ""

        return """
        {
          "log": {
            "level": "info",
            "timestamp": true
          },
          "dns": {
            "servers": [
              {
                "tag": "dns-cf-tcp",
                "address": "tcp://1.1.1.1",
                "detour": "proton-out"
              },
              {
                "tag": "dns-google-tcp",
                "address": "tcp://8.8.8.8",
                "detour": "proton-out"
              }
            ],
            "final": "dns-cf-tcp",
            "strategy": "ipv4_only"
          },
          "inbounds": [
            $tunInboundBlock
            {
              "type": "socks",
              "tag": "socks-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": $listenPort,
              "sniff": true
            },
            {
              "type": "http",
              "tag": "http-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": ${listenPort - 1},
              "sniff": true
            }
          ],
          "outbounds": [
            {
              "type": "wireguard",
              "tag": "warp-out",
              "server": "${warpIdentity.endpoint}",
              "server_port": ${warpIdentity.port},
              "local_address": ["${warpIdentity.ipv4}/32"],
              "private_key": "${warpIdentity.privateKey}",
              "peer_public_key": "${warpIdentity.publicKey}",
              "reserved": [${warpIdentity.reserved.joinToString(", ")}],
              "mtu": 1280$keepaliveProp
            },
            {
              "type": "wireguard",
              "tag": "proton-out",
              "detour": "warp-out",
              "server": "$endpointHost",
              "server_port": $endpointPort,
              "local_address": ["$cleanV4"],
              "private_key": "$privateKey",
              "peer_public_key": "$publicKey",
              "mtu": $mtu$keepaliveProp
            },
            {
              "type": "direct",
              "tag": "direct"
            }
          ],
          "route": {
            "final": "proton-out"
          }
        }
        """.trimIndent()
    }

    @Synchronized
    fun stop() {
        stopInternal()
    }

    private fun stopChildProcessOnly() {
        try {
            process?.let { p ->
                if (p.isAlive) {
                    p.destroy()
                    p.waitFor(1000, TimeUnit.MILLISECONDS)
                    if (p.isAlive) p.destroyForcibly()
                }
            }
        } catch (_: Exception) {}
        process = null
        runCatching { logThread?.interrupt() }
        logThread = null
    }

    private fun stopInternal() {
        isRunning.set(false)
        verifiedExitIp = null
        stopChildProcessOnly()
        runCatching { warpUdpRelay?.close() }
        warpUdpRelay = null
    }

    fun isConnected(): Boolean =
        isRunning.get() && process?.isAlive == true && !verifiedExitIp.isNullOrBlank()

    fun isHealthy(): Boolean =
        isRunning.get() && process?.isAlive == true && !verifiedExitIp.isNullOrBlank() &&
            isPortListening("127.0.0.1", localListenPort)

    /**
     * Strictly verifies that an endpoint IP belongs to Cloudflare WARP ranges
     * (`162.159.*`, `188.114.*`, `198.41.*`, `172.64.*`) so ProtonVPN's server IP
     * (`37.19.199.139`) is NEVER selected as the outer `warp-out` endpoint.
     */
    private fun isCloudflareWarpIp(ip: String): Boolean {
        val clean = ip.trim()
        return clean.startsWith("162.159.") ||
            clean.startsWith("188.114.") ||
            clean.startsWith("198.41.") ||
            clean.startsWith("172.64.")
    }

    private fun resolveBestSavedWarpEndpoint(workDir: File): Pair<String, Int> {
        val candidateFiles = listOf(
            File(workDir, "aether-active-endpoint.txt"),
            File(workDir, "aether.toml.lastconn"),
            File(workDir, "aether-wg.toml.lastconn")
        )
        val epRegex = Regex("""\b((?:162\.159|188\.114|198\.41|172\.64)\.\d{1,3}\.\d{1,3}):(\d{2,5})\b""")
        for (f in candidateFiles) {
            runCatching {
                if (f.exists() && f.length() > 0) {
                    val m = epRegex.find(f.readText())
                    if (m != null) {
                        val host = m.groupValues[1]
                        val port = m.groupValues[2].toIntOrNull() ?: 2408
                        if (isCloudflareWarpIp(host)) {
                            return host to port
                        }
                    }
                }
            }
        }
        return "188.114.97.1" to 4500
    }

    private fun loadOrRegisterWarpIdentity(workDir: File, customPrivateKey: String): WarpIdentity {
        val searchDirs = listOf(
            workDir,
            File(System.getProperty("user.home") ?: ".", ".aether"),
            File(System.getenv("AppData") ?: ".", "AetherST-Tunnel/bin")
        )
        val bestEndpoint = resolveBestSavedWarpEndpoint(workDir)

        for (dir in searchDirs) {
            if (!dir.exists() || !dir.isDirectory) continue
            val priorityNames = listOf("aether.toml", "aether-wg.toml", "aether-singbox-warp.toml", "aether-masque.toml")
            val allTomls = (priorityNames.map { File(dir, it) } +
                (dir.listFiles()?.filter { it.name.endsWith(".toml") && !it.name.contains("secondary") && !it.name.contains("gool") } ?: emptyList()))
                .distinctBy { it.absolutePath }
            for (f in allTomls) {
                if (f.exists() && f.length() > 0) {
                    val parsed = parseWarpIdentityFromToml(f, customPrivateKey, bestEndpoint)
                    if (parsed != null) return parsed
                }
            }
        }

        // Register a real Cloudflare WARP identity through Layer-1's active SOCKS5 proxy (primarySocksHost:primarySocksPort)
        val keyPair = WireGuardCrypto.generateKeyPair()
        val registered = registerWarpViaLayer1Socks(keyPair, bestEndpoint, workDir)
        if (registered != null) return registered

        return WarpIdentity(
            deviceId = UUID.randomUUID().toString(),
            accessToken = UUID.randomUUID().toString(),
            endpoint = bestEndpoint.first,
            port = bestEndpoint.second,
            ipv4 = "172.16.0.2",
            ipv6 = "2606:4700:110::2",
            privateKey = keyPair.privateKey,
            publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            clientId = "AAAA",
            reserved = listOf(0, 0, 0)
        )
    }

    private fun registerWarpViaLayer1Socks(
        keyPair: WireGuardCrypto.KeyPair,
        bestEndpoint: Pair<String, Int>,
        workDir: File
    ): WarpIdentity? {
        return try {
            val proxy = if (isPortListening(primarySocksHost, primarySocksPort)) {
                java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress(primarySocksHost, primarySocksPort))
            } else {
                java.net.Proxy.NO_PROXY
            }
            val url = java.net.URI("https://api.cloudflareclient.com/v0a2158/reg").toURL()
            val conn = (url.openConnection(proxy) as java.net.HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 8000
                readTimeout = 8000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("CF-Client-Version", "a-6.30-3596")
                setRequestProperty("User-Agent", "okhttp/3.12.1")
            }
            val payload = """{"key":"${keyPair.publicKey}","install_id":"","fcm_token":"","model":"PC","serial_number":"${UUID.randomUUID()}","locale":"en_US"}"""
            conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
            if (conn.responseCode !in 200..299) return null
            val resp = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val v4 = Regex(""""v4"\s*:\s*"([^"]+)"""").find(resp)?.groupValues?.get(1)?.substringBefore('/') ?: "172.16.0.2"
            val v6 = Regex(""""v6"\s*:\s*"([^"]+)"""").find(resp)?.groupValues?.get(1)?.substringBefore('/') ?: "2606:4700:110::2"
            val clientId = Regex(""""client_id"\s*:\s*"([^"]+)"""").find(resp)?.groupValues?.get(1) ?: "AAAA"
            val reserved = mutableListOf(0, 0, 0)
            runCatching {
                val b = Base64.getDecoder().decode(clientId)
                if (b.size >= 3) {
                    reserved[0] = b[0].toInt() and 0xFF
                    reserved[1] = b[1].toInt() and 0xFF
                    reserved[2] = b[2].toInt() and 0xFF
                }
            }
            val id = WarpIdentity(
                deviceId = UUID.randomUUID().toString(),
                accessToken = UUID.randomUUID().toString(),
                endpoint = bestEndpoint.first,
                port = bestEndpoint.second,
                ipv4 = v4,
                ipv6 = v6,
                privateKey = keyPair.privateKey,
                publicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                clientId = clientId,
                reserved = reserved
            )
            runCatching {
                File(workDir, "aether-singbox-warp.toml").writeText(
                    """
                    device_id = "${id.deviceId}"
                    access_token = "${id.accessToken}"
                    ipv4 = "${id.ipv4}"
                    ipv6 = "${id.ipv6}"
                    wg_private_key = "${id.privateKey}"
                    wg_peer_public_key = "${id.publicKey}"
                    client_id = "${id.clientId}"
                    assigned_endpoint = "${id.endpoint}:${id.port}"
                    """.trimIndent()
                )
            }
            LogRepository.i("[WgExit] Registered fresh Cloudflare WARP identity for Stage 2 (${id.ipv4})", "WgExit")
            id
        } catch (_: Exception) {
            null
        }
    }

    private fun parseWarpIdentityFromToml(
        file: File,
        customPrivateKey: String,
        bestEndpoint: Pair<String, Int>
    ): WarpIdentity? {
        return try {
            val text = file.readText()
            if (text.contains("custom-wg-inner")) return null
            var devId = UUID.randomUUID().toString()
            var token = UUID.randomUUID().toString()
            var endpoint = bestEndpoint.first
            var port = bestEndpoint.second
            var ipv4 = "172.16.0.2"
            var ipv6 = "2606:4700:110::2"
            var privKey = ""
            var pubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
            var clientId = "AAAA"
            val reservedList = mutableListOf(0, 0, 0)

            for (line in text.lines()) {
                val clean = line.substringBefore('#').trim()
                if (!clean.contains('=')) continue
                val k = clean.substringBefore('=').trim().lowercase()
                val v = clean.substringAfter('=').trim().trim('"', '\'')
                when (k) {
                    "device_id" -> if (v.isNotBlank()) devId = v
                    "access_token" -> if (v.isNotBlank()) token = v
                    "assigned_endpoint" -> {
                        if (v.isNotBlank() && !v.startsWith("0.0.0.0")) {
                            val candidateHost = v.substringBefore(':')
                            val candidatePort = v.substringAfter(':', "2408").toIntOrNull() ?: 2408
                            // Only accept assigned_endpoint if bestEndpoint wasn't already resolved from active scan
                            // AND the candidateHost is a real Cloudflare WARP IP
                            if (!isCloudflareWarpIp(endpoint) && isCloudflareWarpIp(candidateHost)) {
                                endpoint = candidateHost
                                port = candidatePort
                            }
                        }
                    }
                    "ipv4" -> if (v.isNotBlank()) ipv4 = v.substringBefore('/')
                    "ipv6" -> if (v.isNotBlank()) ipv6 = v.substringBefore('/')
                    "wg_private_key" -> if (v.isNotBlank()) privKey = v
                    "wg_peer_public_key" -> if (v.isNotBlank()) pubKey = v
                    "client_id" -> {
                        if (v.isNotBlank()) {
                            clientId = v
                            runCatching {
                                val bytes = Base64.getDecoder().decode(v)
                                if (bytes.size >= 3) {
                                    reservedList[0] = bytes[0].toInt() and 0xFF
                                    reservedList[1] = bytes[1].toInt() and 0xFF
                                    reservedList[2] = bytes[2].toInt() and 0xFF
                                }
                            }
                        }
                    }
                }
            }

            if (privKey.isNotBlank() && privKey != customPrivateKey) {
                WarpIdentity(
                    deviceId = devId,
                    accessToken = token,
                    endpoint = endpoint,
                    port = port,
                    ipv4 = ipv4,
                    ipv6 = ipv6,
                    privateKey = privKey,
                    publicKey = pubKey,
                    clientId = clientId,
                    reserved = reservedList
                )
            } else null
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveEndpointHostIfNeeded(host: String): String {
        val isIpv4 = host.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
        val isIpv6 = host.contains(':')
        if (isIpv4 || isIpv6) return host
        return runCatching {
            InetAddress.getAllByName(host)
                .firstOrNull { it is Inet4Address }
                ?.hostAddress ?: host
        }.getOrDefault(host)
    }

    private fun findSingBoxBinary(): String? {
        val binName = if ((System.getProperty("os.name") ?: "").lowercase().contains("win")) "sing-box.exe" else "sing-box"
        val candidates = listOf(
            File("composeApp/src/desktopMain/resources/bin", binName),
            File("bin", binName),
            File(binName)
        )
        return candidates.firstOrNull { it.exists() && it.isFile }?.absolutePath
    }

    /**
     * Performs a real end-to-end HTTP probe over the local Sing-box SOCKS5 listener (`127.0.0.1:10805`)
     * to raw IPv4 `1.1.1.1:80` / `1.0.0.1:80` (`/cdn-cgi/trace`) so zero DNS lookup is required
     * to verify the WireGuard data-plane and confirm the non-Iran exit IP.
     */
    private fun probeExitViaSocks(socksPort: Int): ExitProbeResult? {
        val targets = listOf(
            byteArrayOf(1, 1, 1, 1) to "1.1.1.1",
            byteArrayOf(1, 0, 0, 1) to "1.0.0.1"
        )
        for ((ipBytes, hostHeader) in targets) {
            try {
                Socket().use { socket ->
                    socket.soTimeout = 2800
                    socket.connect(InetSocketAddress("127.0.0.1", socksPort), 1500)
                    val out = socket.getOutputStream()
                    val input = socket.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val authResp = ByteArray(2)
                    readFully(input, authResp)
                    if (authResp[0] == 0x05.toByte() && authResp[1] == 0x00.toByte()) {
                        val req = byteArrayOf(
                            0x05, 0x01, 0x00, 0x01,
                            ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3],
                            0x00, 0x50
                        )
                        out.write(req)
                        out.flush()
                        val connResp = ByteArray(4)
                        readFully(input, connResp)
                        if (connResp[1] == 0x00.toByte()) {
                            when (connResp[3]) {
                                0x01.toByte() -> readFully(input, ByteArray(6))
                                0x03.toByte() -> {
                                    val len = input.read()
                                    if (len > 0) readFully(input, ByteArray(len + 2))
                                }
                                0x04.toByte() -> readFully(input, ByteArray(18))
                            }
                            val httpReq = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $hostHeader\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n"
                            out.write(httpReq.toByteArray(Charsets.US_ASCII))
                            out.flush()
                            val text = input.bufferedReader(Charsets.US_ASCII).readText()
                            val ip = Regex("""(?m)^ip=(.+)$""").find(text)?.groupValues?.get(1)?.trim().orEmpty()
                            val loc = Regex("""(?m)^loc=(.+)$""").find(text)?.groupValues?.get(1)?.trim().orEmpty()
                            if (ip.isNotBlank()) {
                                return ExitProbeResult(ip = ip, country = loc)
                            }
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        return null
    }

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val count = input.read(buffer, offset, buffer.size - offset)
            if (count < 0) throw java.io.EOFException("Premature EOF")
            offset += count
        }
    }

    private fun isPortListening(host: String, port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 250)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        const val INNER_WG_SAFE_MTU = 1120

        fun probeProfilesFast(
            profiles: List<CustomWireGuardConfig>,
            timeoutMs: Int = 1200
        ): List<CustomWireGuardConfig> {
            val valid = profiles.filter { it.isValid() }
            if (valid.isEmpty()) return profiles

            val executor = Executors.newFixedThreadPool(valid.size.coerceIn(1, 8))
            val updated = ConcurrentHashMap<String, Long>()

            val futures = valid.map { cfg ->
                executor.submit {
                    val endpoint = cfg.endpoint.substringBefore(':').trim()
                    val port = cfg.endpoint.substringAfter(':', "51820").toIntOrNull() ?: 51820
                    val start = System.currentTimeMillis()
                    var ping = -1L
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(endpoint, port), timeoutMs)
                            ping = System.currentTimeMillis() - start
                        }
                    } catch (_: Exception) {
                        val elapsed = System.currentTimeMillis() - start
                        if (elapsed in 10..timeoutMs) {
                            ping = elapsed
                        }
                    }
                    updated[cfg.id] = ping
                }
            }

            for (f in futures) {
                runCatching { f.get(timeoutMs.toLong() + 200, TimeUnit.MILLISECONDS) }
            }
            executor.shutdownNow()

            return profiles.map { p ->
                val newPing = updated[p.id]
                if (newPing != null && newPing > 0) p.copy(lastPingMs = newPing) else p
            }
        }

        fun selectFastestProfile(
            profiles: List<CustomWireGuardConfig>,
            fallback: CustomWireGuardConfig
        ): CustomWireGuardConfig {
            val valid = profiles.filter { it.isValid() }
            if (valid.isEmpty()) return fallback
            if (valid.size == 1) return valid.first()

            val sorted = valid.sortedBy { if (it.lastPingMs > 0) it.lastPingMs else Long.MAX_VALUE }
            return sorted.first()
        }
    }
}
