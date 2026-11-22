package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import java.io.BufferedReader
import java.io.DataInputStream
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
 * Multi-Engine Layer-2 WireGuard Exit Tunnel Manager (ProtonVPN / Custom WireGuard over Layer-1 Aether).
 *
 * Implements 3 automatic chaining methods with instant lock-free cancellation (zero ANR):
 *  - Method 1 (Sing-box v1.14.4 + LocalSocks5UdpBridge with RFC 1928 `0.0.0.0:0` UDP ASSOCIATE):
 *    Layer-1 `libaether.so` requires `0.0.0.0:0` in the SOCKS5 `UDP ASSOCIATE` request to latch onto the
 *    local UDP client socket (`udp relay ... latched to client ...`). Standard `sing-box` sends the remote
 *    ProtonVPN server IP (`37.19.199.139:51820`) as `DST.ADDR` in `UDP ASSOCIATE`, which causes `libaether.so`
 *    to drop packets from `127.0.0.1`. `LocalSocks5UdpBridge` performs the `0.0.0.0:0` `UDP ASSOCIATE`
 *    handshake with `127.0.0.1:1819` and bridges raw WireGuard UDP packets between `sing-box` (`proton-out`,
 *    `mtu: 1120`) and `libaether.so`'s UDP relay port.
 *  - Method 2 (Native Dual-Aether Engine via `libaether.so --upstream socks5://127.0.0.1:1819`):
 *    Runs a second isolated `libaether.so` instance in `proton_wg/` with `--wg --noize off --peer <proton_ip:port>
 *    --wg-config proton.toml --api-address 127.0.0.1:1 --upstream socks5://127.0.0.1:1819 --bind 127.0.0.1:10805`,
 *    using `libaether.so`'s built-in `src\upstream.rs` SOCKS5 UDP relay client.
 *  - Method 3 (Sing-box v1.14.4 Wire-to-Wire with `LocalWarpUdpRelay` Same-5-Tuple GFW Noise):
 *    Injects GFW noise packets on the exact same UDP 5-tuple 15ms before the 148-byte WireGuard Type-1
 *    Handshake Initiation packet to the verified Cloudflare WARP endpoint (`warp-out` MTU 1280 -> `proton-out` MTU 1120).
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
    @Volatile private var process: Process? = null
    @Volatile private var logThread: Thread? = null
    @Volatile private var configFile: File? = null
    @Volatile private var socksUdpBridge: LocalSocks5UdpBridge? = null
    @Volatile private var warpUdpRelay: LocalWarpUdpRelay? = null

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
     * Bridges raw WireGuard UDP datagrams from `127.0.0.1:listenPort` (used by `sing-box` `proton-out` as its
     * WireGuard server endpoint) into Layer-1 `libaether.so`'s SOCKS5 `UDP ASSOCIATE` relay on `127.0.0.1:1819`.
     *
     * Explicitly sends `DST.ADDR = 0.0.0.0:0` in the SOCKS5 `UDP ASSOCIATE` handshake so `libaether.so`
     * (`src\socks.rs`) latches onto `relayUdpSock`'s local port and forwards all UDP packets to `remoteHost:remotePort`.
     */
    private inner class LocalSocks5UdpBridge(
        private val socksHost: String,
        private val socksPort: Int,
        private val remoteHost: String,
        private val remotePort: Int
    ) {
        private val active = AtomicBoolean(true)
        private var tcpControlSock: Socket? = null
        private val localWgSock = DatagramSocket(InetSocketAddress("127.0.0.1", 0)).apply {
            soTimeout = 0
            receiveBufferSize = 512 * 1024
            sendBufferSize = 512 * 1024
        }
        private val relayUdpSock = DatagramSocket(InetSocketAddress("127.0.0.1", 0)).apply {
            soTimeout = 0
            receiveBufferSize = 512 * 1024
            sendBufferSize = 512 * 1024
        }
        @Volatile private var wgClientAddr: InetSocketAddress? = null
        @Volatile private var aetherUdpRelayAddr: InetSocketAddress? = null

        val listenPort: Int get() = localWgSock.localPort

        fun start(): Boolean {
            return try {
                val targetIpBytes = InetAddress.getByName(remoteHost).address
                if (targetIpBytes.size != 4) {
                    close()
                    return false
                }

                val ctrl = Socket()
                ctrl.tcpNoDelay = true
                ctrl.keepAlive = true
                ctrl.soTimeout = 5000
                ctrl.connect(InetSocketAddress(socksHost, socksPort), 3000)
                tcpControlSock = ctrl

                val out = ctrl.getOutputStream()
                val ins = DataInputStream(ctrl.getInputStream())

                // 1. SOCKS5 Greeting (NO AUTH = 0x00)
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                if (ins.read() != 0x05 || ins.read() != 0x00) {
                    close()
                    return false
                }

                // 2. SOCKS5 UDP ASSOCIATE (cmd = 0x03) with explicit 0.0.0.0:0 so libaether.so latches onto relayUdpSock
                out.write(
                    byteArrayOf(
                        0x05, 0x03, 0x00, 0x01,
                        0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00
                    )
                )
                out.flush()

                val ver = ins.read()
                val rep = ins.read()
                ins.read() // RSV
                val atyp = ins.read()
                if (ver != 0x05 || rep != 0x00) {
                    LogRepository.w("[WgExit] Layer-1 SOCKS5 UDP ASSOCIATE returned rep=$rep", "WgExit")
                    close()
                    return false
                }

                val bndHost = when (atyp) {
                    0x01 -> {
                        val ip = ByteArray(4)
                        ins.readFully(ip)
                        InetAddress.getByAddress(ip).hostAddress ?: "127.0.0.1"
                    }
                    0x03 -> {
                        val len = ins.readUnsignedByte()
                        val d = ByteArray(len)
                        ins.readFully(d)
                        String(d, Charsets.US_ASCII)
                    }
                    0x04 -> {
                        val ip6 = ByteArray(16)
                        ins.readFully(ip6)
                        "127.0.0.1"
                    }
                    else -> {
                        close()
                        return false
                    }
                }
                val bndPort = ins.readUnsignedShort()
                if (bndPort <= 0) {
                    close()
                    return false
                }
                ctrl.soTimeout = 0
                val effectiveRelayHost = if (bndHost == "0.0.0.0" || bndHost == "::" || bndHost == "0:0:0:0:0:0:0:0") socksHost else bndHost
                val relayTarget = InetSocketAddress(effectiveRelayHost, bndPort)
                aetherUdpRelayAddr = relayTarget

                LogRepository.i(
                    "[WgExit] Layer-1 SOCKS5 UDP ASSOCIATE relay established at $effectiveRelayHost:$bndPort (local WG bridge port=$listenPort -> Proton $remoteHost:$remotePort)",
                    "WgExit"
                )

                val socksHeader = byteArrayOf(
                    0x00, 0x00, 0x00, 0x01,
                    targetIpBytes[0], targetIpBytes[1], targetIpBytes[2], targetIpBytes[3],
                    ((remotePort ushr 8) and 0xFF).toByte(),
                    (remotePort and 0xFF).toByte()
                )

                // Tx Thread: Raw WireGuard UDP from Sing-box -> prepend 10-byte SOCKS5 UDP header -> libaether.so UDP relay
                Thread({
                    val inBuf = ByteArray(2048)
                    val outBuf = ByteArray(2060)
                    System.arraycopy(socksHeader, 0, outBuf, 0, 10)
                    while (active.get() && !localWgSock.isClosed && !relayUdpSock.isClosed) {
                        try {
                            val pkt = DatagramPacket(inBuf, inBuf.size)
                            localWgSock.receive(pkt)
                            val len = pkt.length
                            if (len <= 0) continue
                            wgClientAddr = InetSocketAddress(pkt.address, pkt.port)
                            System.arraycopy(inBuf, 0, outBuf, 10, len)
                            relayUdpSock.send(DatagramPacket(outBuf, 0, 10 + len, relayTarget))
                        } catch (_: Exception) {
                            if (!active.get()) break
                        }
                    }
                }, "WgSocksUdpBridge-Tx").apply { isDaemon = true; start() }

                // Rx Thread: SOCKS5 UDP from libaether.so -> strip SOCKS5 UDP header -> Raw WireGuard UDP to Sing-box
                Thread({
                    val inBuf = ByteArray(2060)
                    while (active.get() && !relayUdpSock.isClosed && !localWgSock.isClosed) {
                        try {
                            val pkt = DatagramPacket(inBuf, inBuf.size)
                            relayUdpSock.receive(pkt)
                            val totalLen = pkt.length
                            if (totalLen <= 10) continue
                            val dstClient = wgClientAddr ?: continue
                            val hdrLen = when (inBuf[3].toInt() and 0xFF) {
                                0x01 -> 10
                                0x04 -> 22
                                0x03 -> 7 + (inBuf[4].toInt() and 0xFF)
                                else -> 10
                            }
                            if (totalLen <= hdrLen) continue
                            val payloadLen = totalLen - hdrLen
                            localWgSock.send(DatagramPacket(inBuf, hdrLen, payloadLen, dstClient))
                        } catch (_: Exception) {
                            if (!active.get()) break
                        }
                    }
                }, "WgSocksUdpBridge-Rx").apply { isDaemon = true; start() }

                true
            } catch (e: Exception) {
                LogRepository.w("[WgExit] LocalSocks5UdpBridge setup error: ${e.message}", "WgExit")
                close()
                false
            }
        }

        fun close() {
            active.set(false)
            runCatching { localWgSock.close() }
            runCatching { relayUdpSock.close() }
            runCatching { tcpControlSock?.close() }
            tcpControlSock = null
        }
    }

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

    /**
     * Non-synchronized start() that checks `isRunning.get()` every 100ms so `stop()` can abort
     * in-progress handshakes immediately in < 50ms without ever blocking Android's Main UI Thread.
     */
    fun start(): Boolean {
        if (isRunning.get() && isHealthy()) return true
        stopInternalSync()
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
            val aetherBin = findAetherBinary(singBoxBin, workDir)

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
            val layer1Ready = isPortListening(primarySocksHost, primarySocksPort)

            // =========================================================================
            // METHOD 1: Sing-box v1.14.4 + LocalSocks5UdpBridge (0.0.0.0:0 UDP ASSOCIATE over Layer-1 libaether.so)
            // =========================================================================
            if (isRunning.get() && layer1Ready && singBoxBin != null) {
                for (tryPort in candidatePorts.take(2)) {
                    if (!isRunning.get()) return false
                    runCatching { socksUdpBridge?.close() }
                    val bridge = LocalSocks5UdpBridge(
                        socksHost = primarySocksHost,
                        socksPort = primarySocksPort,
                        remoteHost = endpointHost,
                        remotePort = tryPort
                    )
                    if (bridge.start()) {
                        socksUdpBridge = bridge
                        LogRepository.i(
                            "[WgExit] Method 1: Chaining Sing-box proton-out ($endpointHost:$tryPort via UDP bridge 127.0.0.1:${bridge.listenPort}, MTU=$INNER_WG_SAFE_MTU) over Layer-1 SOCKS5 ($primarySocksHost:$primarySocksPort)...",
                            "WgExit"
                        )
                        val bridgeJson = buildSingBoxBridgedProtonConfig(
                            listenPort = localListenPort,
                            bridgeHost = "127.0.0.1",
                            bridgePort = bridge.listenPort,
                            v4 = v4,
                            privateKey = config.privateKey.trim(),
                            publicKey = config.publicKey.trim(),
                            mtu = INNER_WG_SAFE_MTU
                        )
                        val m1File = File(workDir, "singbox-wg-m1.json")
                        m1File.writeText(bridgeJson)
                        configFile = m1File

                        if (launchAndVerifyProcess(listOf(singBoxBin, "run", "-c", m1File.absolutePath), workDir, waitMs = 6_500L)) {
                            LogRepository.i(
                                "[WgExit] Method 1 connected! ProtonVPN exit verified via 0.0.0.0:0 SOCKS5 UDP bridge ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                                "WgExit"
                            )
                            return true
                        }
                        runCatching { bridge.close() }
                        socksUdpBridge = null
                    }
                }
            }

            if (!isRunning.get()) return false

            // =========================================================================
            // METHOD 2: Native Dual-Aether Chain (libaether.so --wg --noize off --upstream socks5://127.0.0.1:1819)
            // =========================================================================
            if (isRunning.get() && layer1Ready && aetherBin != null) {
                val protonDir = File(workDir, "proton_wg").apply { mkdirs() }
                for (tryPort in candidatePorts.take(2)) {
                    if (!isRunning.get()) return false
                    val protonToml = File(protonDir, "proton.toml")
                    // Clean any stale lastconn in proton_wg/
                    protonDir.listFiles()?.forEach { f ->
                        if (f.name.contains("lastconn") || f.name.endsWith(".corrupt")) runCatching { f.delete() }
                    }
                    protonToml.writeText(
                        """
                        device_id = "${UUID.randomUUID()}"
                        access_token = "${UUID.randomUUID()}"
                        ipv4 = "$v4"
                        ipv6 = "${v6.ifBlank { "2606:4700:110::2" }}"
                        wg_private_key = "${config.privateKey.trim()}"
                        wg_peer_public_key = "${config.publicKey.trim()}"
                        assigned_endpoint = "$endpointHost:$tryPort"
                        client_id = "AAAA"
                        """.trimIndent()
                    )
                    LogRepository.i(
                        "[WgExit] Method 2: Chaining native Layer-2 Aether core ($endpointHost:$tryPort, noize=off) via --upstream socks5://$primarySocksHost:$primarySocksPort...",
                        "WgExit"
                    )
                    val cmd = listOf(
                        aetherBin,
                        "--bind", "127.0.0.1:$localListenPort",
                        "--http-proxy", "127.0.0.1:${localListenPort - 1}",
                        "--wg",
                        "-4",
                        "--noize", "off",
                        "--peer", "$endpointHost:$tryPort",
                        "--wg-peer", "$endpointHost:$tryPort",
                        "--config", protonToml.absolutePath,
                        "--wg-config", protonToml.absolutePath,
                        "--api-address", "127.0.0.1:1",
                        "--upstream", "socks5://$primarySocksHost:$primarySocksPort",
                        "--no-data-check",
                        "--keepalive", "25"
                    )
                    val envMap = mapOf(
                        "AETHER_REPROVISION" to "0",
                        "AETHER_WG_NO_DATA_CHECK" to "1",
                        "AETHER_NOIZE" to "off"
                    )
                    if (launchAndVerifyProcess(cmd, protonDir, waitMs = 6_500L, extraEnv = envMap)) {
                        LogRepository.i(
                            "[WgExit] Method 2 connected! ProtonVPN exit verified via native Aether --upstream chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                            "WgExit"
                        )
                        return true
                    }
                }
            }

            if (!isRunning.get()) return false

            // =========================================================================
            // METHOD 3: Sing-box v1.14.4 Wire-to-Wire (LocalWarpUdpRelay GFW Noise -> warp-out MTU 1280 -> proton-out MTU 1120)
            // =========================================================================
            if (isRunning.get() && singBoxBin != null) {
                val warpIdentity = loadOrRegisterWarpIdentity(workDir, config.privateKey.trim())
                if (!isRunning.get()) return false
                LogRepository.i(
                    "[WgExit] Method 3: Starting same-socket GFW noise relay to verified Cloudflare WARP edge ${warpIdentity.endpoint}:${warpIdentity.port}...",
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

                for (tryPort in candidatePorts.take(2)) {
                    if (!isRunning.get()) return false
                    LogRepository.i(
                        "[WgExit] Method 3: Chaining Sing-box warp-out (${warpIdentity.endpoint}:${warpIdentity.port} via relay:${relay.listenPort}, MTU=1280) -> proton-out ($endpointHost:$tryPort, MTU=$INNER_WG_SAFE_MTU)...",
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
                    val stage3File = File(workDir, "singbox-wg-w2w.json")
                    stage3File.writeText(w2wJson)
                    configFile = stage3File

                    if (launchAndVerifyProcess(listOf(singBoxBin, "run", "-c", stage3File.absolutePath), workDir, waitMs = 6_500L)) {
                        LogRepository.i(
                            "[WgExit] Method 3 connected! ProtonVPN exit verified via Wire-to-Wire chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                            "WgExit"
                        )
                        return true
                    }
                }
            }

            lastErrorMessage = "ProtonVPN WireGuard Layer-2 handshake timed out across all 3 methods ($endpointHost). Check if Proton profile keys/endpoint are active."
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            stopInternalSync()
            false
        } catch (e: Exception) {
            lastErrorMessage = "Layer-2 WireGuard exception: ${e.message}"
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            stopInternalSync()
            false
        }
    }

    private fun launchAndVerifyProcess(
        cmd: List<String>,
        workDir: File,
        waitMs: Long,
        extraEnv: Map<String, String> = emptyMap()
    ): Boolean {
        return try {
            stopChildProcessOnly()
            if (!isRunning.get()) return false
            val pb = ProcessBuilder(cmd)
            pb.directory(workDir)
            if (extraEnv.isNotEmpty()) {
                pb.environment().putAll(extraEnv)
            }
            pb.redirectErrorStream(true)
            val proc = pb.start()
            process = proc

            logThread = Thread({
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (proc.isAlive && reader.readLine().also { line = it } != null) {
                            val l = line ?: break
                            if (l.contains("ERROR", ignoreCase = true) || l.contains("FATAL", ignoreCase = true) || l.contains("[-]", ignoreCase = true)) {
                                LogRepository.e("[WgExitCore] $l", "WgExit")
                            } else {
                                LogRepository.i("[WgExitCore] $l", "WgExit")
                            }
                        }
                    }
                } catch (_: Exception) {}
            }, "WgExit-Logger").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + waitMs
            while (isRunning.get() && System.currentTimeMillis() < deadline) {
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
                Thread.sleep(120)
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Generates Sing-box v1.14.4 config for Method 1:
     * `proton-out` dials `127.0.0.1:<bridgePort>` (our `LocalSocks5UdpBridge` which already holds an active
     * `0.0.0.0:0` SOCKS5 `UDP ASSOCIATE` session through Layer-1 `libaether.so` `127.0.0.1:1819`).
     */
    fun buildSingBoxBridgedProtonConfig(
        listenPort: Int,
        bridgeHost: String,
        bridgePort: Int,
        v4: String,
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
              "type": "wireguard",
              "tag": "proton-out",
              "server": "$bridgeHost",
              "server_port": $bridgePort,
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

    /**
     * Lock-free, instant stop() that never blocks Android's Main UI Thread (prevents ANR).
     */
    fun stop() {
        isRunning.set(false)
        verifiedExitIp = null
        val proc = process
        process = null
        val bridge = socksUdpBridge
        socksUdpBridge = null
        val relay = warpUdpRelay
        warpUdpRelay = null
        val lt = logThread
        logThread = null
        Thread({
            runCatching { bridge?.close() }
            runCatching { relay?.close() }
            runCatching {
                if (proc != null && proc.isAlive) {
                    proc.destroyForcibly()
                }
            }
            runCatching { lt?.interrupt() }
        }, "WgExit-AsyncStop").apply { isDaemon = true; start() }
    }

    private fun stopChildProcessOnly() {
        val proc = process
        process = null
        val lt = logThread
        logThread = null
        runCatching {
            if (proc != null && proc.isAlive) {
                proc.destroyForcibly()
            }
        }
        runCatching { lt?.interrupt() }
    }

    private fun stopInternalSync() {
        isRunning.set(false)
        verifiedExitIp = null
        stopChildProcessOnly()
        runCatching { socksUdpBridge?.close() }
        socksUdpBridge = null
        runCatching { warpUdpRelay?.close() }
        warpUdpRelay = null
    }

    fun isConnected(): Boolean =
        isRunning.get() && process?.isAlive == true && !verifiedExitIp.isNullOrBlank()

    fun isHealthy(): Boolean =
        isRunning.get() && process?.isAlive == true && !verifiedExitIp.isNullOrBlank() &&
            isPortListening("127.0.0.1", localListenPort)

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
        if (!isRunning.get()) return null
        return try {
            val proxy = if (isPortListening(primarySocksHost, primarySocksPort)) {
                java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress(primarySocksHost, primarySocksPort))
            } else {
                java.net.Proxy.NO_PROXY
            }
            val url = java.net.URI("https://api.cloudflareclient.com/v0a2158/reg").toURL()
            val conn = (url.openConnection(proxy) as java.net.HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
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

    private fun findAetherBinary(singBoxBin: String?, workDir: File): String? {
        val isWin = (System.getProperty("os.name") ?: "").lowercase().contains("win")
        val candidates = mutableListOf<File>()
        if (singBoxBin != null) {
            val parent = File(singBoxBin).parentFile
            if (parent != null) {
                candidates.add(File(parent, "libaether.so"))
                candidates.add(File(parent, if (isWin) "aether.exe" else "aether_core"))
            }
        }
        candidates.add(File(workDir, "bin/aether_core"))
        candidates.add(File(workDir, if (isWin) "aether.exe" else "aether_core"))
        candidates.add(File("composeApp/src/desktopMain/resources/bin", if (isWin) "aether.exe" else "aether"))
        return candidates.firstOrNull { it.exists() && it.isFile && it.length() > 0 }?.absolutePath
    }

    private fun probeExitViaSocks(socksPort: Int): ExitProbeResult? {
        if (!isRunning.get()) return null
        val targets = listOf(
            byteArrayOf(1, 1, 1, 1) to "1.1.1.1",
            byteArrayOf(1, 0, 0, 1) to "1.0.0.1"
        )
        for ((ipBytes, hostHeader) in targets) {
            if (!isRunning.get()) return null
            try {
                Socket().use { socket ->
                    socket.soTimeout = 2200
                    socket.connect(InetSocketAddress("127.0.0.1", socksPort), 1200)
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
                s.connect(InetSocketAddress(host, port), 200)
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
