package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.util.WireGuardConfigParser
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

internal fun isSupportedWireGuardSingBoxVersion(version: String): Boolean =
    version.trim() == "1.14.4" || version.trim() == "1.14.7" || version.trim() == "1.14.9"

/**
 * Multi-Engine Layer-2 WireGuard Exit Tunnel Manager (ProtonVPN / Custom WireGuard over Layer-1 Aether).
 *
 * Upgraded in v2.4.4 to full `sing-box 1.14.x` specification compliance & zero-ANR cancellation:
 *  1. Sing-box 1.14.x Schema Compliance:
 *     - Uses top-level `"endpoints": [{ "type": "wireguard", "tag": "proton-out", "system": false, ... }]`
 *       instead of the legacy `"outbounds": [{ "type": "wireguard" }]` removed in sing-box 1.13+.
 *     - Uses sing-box 1.14.0+ typed DNS server objects (including Proton internal DNS + CF/Google fallback)
 *       with `"route": { "default_domain_resolver": ..., "final": "proton-out" }` and bounded `connect_timeout`.
 *     - Propagates `pre_shared_key`, IPv4 + IPv6 interface `address` list, `allowed_ips` (IPv4 + IPv6), and `persistent_keepalive_interval`.
 *  2. Chaining Methods over Layer-1 (`libaether.so`):
 *     - Method 1A (Sing-box WireGuard Endpoint + `LocalSocks5UdpBridge` with `0.0.0.0:0` SOCKS5 `UDP ASSOCIATE`):
 *       Establishes a RFC 1928 `0.0.0.0:0` `UDP ASSOCIATE` session on `libaether.so` (`127.0.0.1:2020`) so `libaether.so` latches
 *       onto the local UDP bridge socket, monitors control-socket EOF for automatic re-association, while Sing-box's `proton-out` dials `127.0.0.1:<bridgePort>`.
 *     - Method 1B (Sing-box WireGuard Endpoint with `"detour": "aether-socks-out"` via `LocalSocks5UdpAssociateNormalizer`):
 *       Normalizes Sing-box's SOCKS5 `UDP ASSOCIATE` target address to `0.0.0.0:0` before forwarding to `libaether.so`.
 *     - Method 2 (Native Dual-Aether Engine via `libaether.so --wg --noize off --upstream socks5://127.0.0.1:2020`):
 *       Runs a second isolated `libaether.so` instance in `proton_wg/` using `src\upstream.rs`.
 *     - Method 3 (Optional explicit fallback only when `allowDirectWarpFallback = true`): NEVER runs silently in chained mode.
 *  3. Real UDP Auto-Select Probing (`probeProfilesFast`):
 *     - Sends a spec-compliant WireGuard Type-1 handshake initiation (Noise_IKpsk2) and
 *       measures the Type-2 response RTT, via Layer-1 SOCKS5 UDP ASSOCIATE when connected
 *       or directly otherwise. Timeouts are never recorded as valid pings.
 */
class WireGuardExitTunnel(
    private val config: CustomWireGuardConfig,
    private val binaryPath: String? = null,
    private val workingDir: String? = null,
    private val primarySocksHost: String = "127.0.0.1",
    private val primarySocksPort: Int = 2020,
    val localListenPort: Int = 10805,
    private val protectDatagramSocket: ((DatagramSocket) -> Boolean)? = null,
    private val forceIpv4ExitDns: Boolean = false,
    private val allowDirectWarpFallback: Boolean = false,
    private val onUnhealthy: ((String) -> Unit)? = null
) {
    private val isRunning = AtomicBoolean(false)
    private val unhealthyNotified = AtomicBoolean(false)
    @Volatile private var process: Process? = null
    @Volatile private var logThread: Thread? = null
    @Volatile private var configFile: File? = null
    @Volatile private var socksUdpBridge: LocalSocks5UdpBridge? = null
    @Volatile private var socksNormalizer: LocalSocks5UdpAssociateNormalizer? = null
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
     * Bridges raw WireGuard UDP datagrams from `127.0.0.1:listenPort` (used by `sing-box` `proton-out` endpoint)
     * into Layer-1 `libaether.so`'s SOCKS5 `UDP ASSOCIATE` relay on `127.0.0.1:2020`.
     *
     * Sends `DST.ADDR = 0.0.0.0:0` in the SOCKS5 `UDP ASSOCIATE` handshake so `libaether.so` (`src\socks.rs`)
     * latches onto `relayUdpSock`'s local port and forwards all UDP packets to `remoteHost:remotePort`.
     * Also watches the RFC 1928 TCP control socket for EOF and transparently re-associates if Layer-1 restarts.
     */
    internal inner class LocalSocks5UdpBridge(
        private val socksHost: String,
        private val socksPort: Int,
        private val remoteHost: String,
        private val remotePort: Int,
        private val retryDelaysMs: LongArray = longArrayOf(150L, 350L, 700L, 1200L, 1800L, 2500L, 3000L)
    ) {
        private val active = AtomicBoolean(true)
        private val controlAlive = AtomicBoolean(false)
        private val recoveryInProgress = AtomicBoolean(false)
        private val lastTxElapsedMs = AtomicLong(0L)
        private val lastRxElapsedMs = AtomicLong(0L)
        private val txPackets = AtomicLong(0L)
        private val rxPackets = AtomicLong(0L)
        private val ioErrorCount = AtomicInteger(0)
        private val ctrlEpoch = AtomicLong(0L)
        private val ctrlLock = Any()

        @Volatile private var tcpControlSock: Socket? = null
        @Volatile private var currentRelayTarget: InetSocketAddress? = null
        @Volatile private var wgClientAddr: InetSocketAddress? = null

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

        val listenPort: Int get() = localWgSock.localPort

        fun isBridgeHealthy(): Boolean {
            if (!active.get() || !controlAlive.get() || localWgSock.isClosed || relayUdpSock.isClosed || currentRelayTarget == null) {
                return false
            }
            val nowElapsedMs = System.nanoTime() / 1_000_000L
            if (io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor.isUdpRelayStalled(
                    nowElapsedMs = nowElapsedMs,
                    lastTxElapsedMs = lastTxElapsedMs.get(),
                    lastRxElapsedMs = lastRxElapsedMs.get(),
                    txPackets = txPackets.get(),
                    rxPackets = rxPackets.get()
                )
            ) return false
            return true
        }

        fun hasBidirectionalTraffic(): Boolean = txPackets.get() > 0L && rxPackets.get() > 0L

        private fun establishUdpAssociate(): InetSocketAddress? {
            if (!active.get()) return null
            val ctrl = Socket()
            return try {
                ctrl.tcpNoDelay = true
                ctrl.keepAlive = true
                ctrl.soTimeout = 5000
                ctrl.connect(InetSocketAddress(socksHost, socksPort), 3000)

                val out = ctrl.getOutputStream()
                val ins = DataInputStream(ctrl.getInputStream())

                // 1. SOCKS5 Greeting (NO AUTH = 0x00)
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                if (ins.read() != 0x05 || ins.read() != 0x00) {
                    runCatching { ctrl.close() }
                    return null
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
                    runCatching { ctrl.close() }
                    return null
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
                        runCatching { ctrl.close() }
                        return null
                    }
                }
                val bndPort = ins.readUnsignedShort()
                if (bndPort <= 0) {
                    runCatching { ctrl.close() }
                    return null
                }
                ctrl.soTimeout = 0
                val effectiveRelayHost = if (bndHost == "0.0.0.0" || bndHost == "::" || bndHost == "0:0:0:0:0:0:0:0") socksHost else bndHost
                val relayTarget = InetSocketAddress(effectiveRelayHost, bndPort)

                val myEpoch = ctrlEpoch.incrementAndGet()
                synchronized(ctrlLock) {
                    runCatching { tcpControlSock?.close() }
                    tcpControlSock = ctrl
                    currentRelayTarget = relayTarget
                    controlAlive.set(true)
                    ioErrorCount.set(0)
                }
                startControlWatcher(ctrl, ins, myEpoch)
                relayTarget
            } catch (e: Exception) {
                runCatching { ctrl.close() }
                null
            }
        }

        private fun startControlWatcher(ctrl: Socket, ins: DataInputStream, epoch: Long) {
            Thread({
                try {
                    val buf = ByteArray(16)
                    while (active.get() && !ctrl.isClosed) {
                        val n = ins.read(buf)
                        if (n <= 0) break
                    }
                } catch (_: Exception) {
                } finally {
                    val wasCurrent = synchronized(ctrlLock) {
                        if (ctrlEpoch.get() == epoch) {
                            controlAlive.set(false)
                            if (tcpControlSock === ctrl) tcpControlSock = null
                            true
                        } else {
                            false
                        }
                    }
                    runCatching { ctrl.close() }
                    if (wasCurrent && active.get()) {
                        LogRepository.w("[WgExit] Layer-1 SOCKS5 UDP ASSOCIATE control socket lost; attempting re-associate", "WgExit")
                        attemptReassociateInBackground()
                    }
                }
            }, "WgSocksUdpBridge-CtrlWatch-$epoch").apply {
                isDaemon = true
                start()
            }
        }

        private fun attemptReassociateInBackground() {
            if (!active.get() || !recoveryInProgress.compareAndSet(false, true)) return
            Thread({
                try {
                    val backoffsMs = retryDelaysMs
                    for (waitMs in backoffsMs) {
                        if (!active.get()) return@Thread
                        if (isPortListening(socksHost, socksPort) && establishUdpAssociate() != null) {
                            LogRepository.i("[WgExit] Layer-1 SOCKS5 UDP ASSOCIATE re-established seamlessly -> $currentRelayTarget", "WgExit")
                            return@Thread
                        }
                        Thread.sleep(waitMs)
                    }
                    if (active.get() && !controlAlive.get()) {
                        notifyUnhealthy("Layer-1 SOCKS5 UDP ASSOCIATE lost and re-associate failed")
                    }
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } finally {
                    recoveryInProgress.set(false)
                }
            }, "WgSocksUdpBridge-Recover").apply {
                isDaemon = true
                start()
            }
        }

        fun start(): Boolean {
            return try {
                val targetAddr = InetAddress.getByName(remoteHost)
                val targetIpBytes = targetAddr.address
                val isV6Target = targetIpBytes.size == 16

                val relayTarget = establishUdpAssociate() ?: run {
                    close()
                    return false
                }

                LogRepository.i(
                    "[WgExit] Layer-1 SOCKS5 UDP ASSOCIATE relay ready at ${relayTarget.hostString}:${relayTarget.port} (local WG bridge port=$listenPort -> Proton $remoteHost:$remotePort)",
                    "WgExit"
                )

                val socksHeader = if (!isV6Target) {
                    byteArrayOf(
                        0x00, 0x00, 0x00, 0x01,
                        targetIpBytes[0], targetIpBytes[1], targetIpBytes[2], targetIpBytes[3],
                        ((remotePort ushr 8) and 0xFF).toByte(),
                        (remotePort and 0xFF).toByte()
                    )
                } else {
                    ByteArray(22).also { hdr ->
                        hdr[0] = 0x00; hdr[1] = 0x00; hdr[2] = 0x00; hdr[3] = 0x04
                        System.arraycopy(targetIpBytes, 0, hdr, 4, 16)
                        hdr[20] = ((remotePort ushr 8) and 0xFF).toByte()
                        hdr[21] = (remotePort and 0xFF).toByte()
                    }
                }
                val hdrSize = socksHeader.size

                // Tx Thread: Raw WireGuard UDP from Sing-box -> prepend SOCKS5 UDP header -> libaether.so UDP relay
                Thread({
                    val inBuf = ByteArray(2048)
                    val outBuf = ByteArray(2048 + hdrSize)
                    System.arraycopy(socksHeader, 0, outBuf, 0, hdrSize)
                    while (active.get() && !localWgSock.isClosed && !relayUdpSock.isClosed) {
                        try {
                            val pkt = DatagramPacket(inBuf, inBuf.size)
                            localWgSock.receive(pkt)
                            val len = pkt.length
                            if (len <= 0) continue
                            wgClientAddr = InetSocketAddress(pkt.address, pkt.port)
                            val target = currentRelayTarget ?: continue
                            System.arraycopy(inBuf, 0, outBuf, hdrSize, len)
                            txPackets.incrementAndGet()
                            lastTxElapsedMs.set(System.nanoTime() / 1_000_000L)
                            relayUdpSock.send(DatagramPacket(outBuf, 0, hdrSize + len, target))
                            ioErrorCount.set(0)
                        } catch (_: Exception) {
                            if (!active.get() || localWgSock.isClosed || relayUdpSock.isClosed) break
                            if (ioErrorCount.incrementAndGet() >= 15) {
                                notifyUnhealthy("Layer-1 UDP bridge TX repeated socket errors")
                                break
                            }
                        }
                    }
                }, "WgSocksUdpBridge-Tx").apply { isDaemon = true; start() }

                // Rx Thread: SOCKS5 UDP from libaether.so -> strip SOCKS5 UDP header -> Raw WireGuard UDP to Sing-box
                Thread({
                    val inBuf = ByteArray(2080)
                    while (active.get() && !relayUdpSock.isClosed && !localWgSock.isClosed) {
                        try {
                            val pkt = DatagramPacket(inBuf, inBuf.size)
                            relayUdpSock.receive(pkt)
                            val totalLen = pkt.length
                            if (totalLen <= 10) continue
                            val dstClient = wgClientAddr ?: continue
                            val rxHdrLen = when (inBuf[3].toInt() and 0xFF) {
                                0x01 -> 10
                                0x04 -> 22
                                0x03 -> 7 + (inBuf[4].toInt() and 0xFF)
                                else -> 10
                            }
                            if (totalLen <= rxHdrLen) continue
                            val payloadLen = totalLen - rxHdrLen
                            rxPackets.incrementAndGet()
                            lastRxElapsedMs.set(System.nanoTime() / 1_000_000L)
                            localWgSock.send(DatagramPacket(inBuf, rxHdrLen, payloadLen, dstClient))
                        } catch (_: Exception) {
                            if (!active.get() || localWgSock.isClosed || relayUdpSock.isClosed) break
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
            controlAlive.set(false)
            synchronized(ctrlLock) {
                currentRelayTarget = null
                runCatching { tcpControlSock?.close() }
                tcpControlSock = null
            }
            runCatching { localWgSock.close() }
            runCatching { relayUdpSock.close() }
        }
    }

    /**
     * Local SOCKS5 Normalizer Proxy for Method 1B (`buildSingBoxSocksDetourConfig`):
     * Intercepts `sing-box`'s SOCKS5 `UDP ASSOCIATE` request (which sends Proton's remote IP in `DST.ADDR`)
     * and rewrites `DST.ADDR:DST.PORT` to `0.0.0.0:0` before forwarding to `libaether.so` (`127.0.0.1:2020`),
     * so `sing-box`'s native `"detour": "aether-socks-out"` works with `libaether.so` without dropping UDP packets!
     */
    private inner class LocalSocks5UdpAssociateNormalizer(
        private val upstreamHost: String,
        private val upstreamPort: Int
    ) {
        private val active = AtomicBoolean(true)
        private val serverSock = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress("127.0.0.1", 0), 64)
        }
        val listenPort: Int get() = serverSock.localPort

        fun start() {
            Thread({
                while (active.get() && !serverSock.isClosed) {
                    val client = try {
                        serverSock.accept()
                    } catch (_: Exception) {
                        break
                    }
                    Thread({ handleClient(client) }, "Socks5Normalizer-Worker").apply {
                        isDaemon = true
                        start()
                    }
                }
            }, "Socks5Normalizer-Accept").apply { isDaemon = true; start() }
        }

        private fun handleClient(client: Socket) {
            var upstream: Socket? = null
            try {
                client.tcpNoDelay = true
                val up = Socket()
                up.tcpNoDelay = true
                up.connect(InetSocketAddress(upstreamHost, upstreamPort), 3000)
                upstream = up

                val cIn = DataInputStream(client.getInputStream())
                val cOut = client.getOutputStream()
                val uIn = DataInputStream(up.getInputStream())
                val uOut = up.getOutputStream()

                // 1. Greeting
                val ver = cIn.read()
                if (ver != 0x05) return
                val nMethods = cIn.readUnsignedByte()
                val methods = ByteArray(nMethods)
                cIn.readFully(methods)
                uOut.write(byteArrayOf(0x05, 0x01, 0x00))
                uOut.flush()
                val uVer = uIn.read()
                val uMethod = uIn.read()
                cOut.write(byteArrayOf(uVer.toByte(), uMethod.toByte()))
                cOut.flush()
                if (uVer != 0x05 || uMethod != 0x00) return

                // 2. Request
                val rVer = cIn.read()
                val cmd = cIn.read()
                val rsv = cIn.read()
                val atyp = cIn.read()
                if (rVer != 0x05) return

                val addrBytes = when (atyp) {
                    0x01 -> ByteArray(4).also { cIn.readFully(it) }
                    0x03 -> {
                        val l = cIn.readUnsignedByte()
                        val d = ByteArray(l).also { cIn.readFully(it) }
                        byteArrayOf(l.toByte()) + d
                    }
                    0x04 -> ByteArray(16).also { cIn.readFully(it) }
                    else -> return
                }
                val portHi = cIn.read()
                val portLo = cIn.read()

                if (cmd == 0x03) {
                    // Rewrite UDP ASSOCIATE target to 0.0.0.0:0 so libaether.so latches onto Sing-box's local UDP socket!
                    uOut.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    uOut.flush()
                } else {
                    uOut.write(byteArrayOf(0x05, cmd.toByte(), rsv.toByte(), atyp.toByte()))
                    uOut.write(addrBytes)
                    uOut.write(byteArrayOf(portHi.toByte(), portLo.toByte()))
                    uOut.flush()
                }

                // Pipe bidirectionally until closed
                val t = Thread({
                    val buf = ByteArray(8192)
                    try {
                        while (active.get()) {
                            val n = uIn.read(buf)
                            if (n < 0) break
                            cOut.write(buf, 0, n)
                            cOut.flush()
                        }
                    } catch (_: Exception) {}
                }, "Socks5Normalizer-Down").apply { isDaemon = true; start() }

                val buf = ByteArray(8192)
                while (active.get()) {
                    val n = cIn.read(buf)
                    if (n < 0) break
                    uOut.write(buf, 0, n)
                    uOut.flush()
                }
                runCatching { t.join(500) }
            } catch (_: Exception) {
            } finally {
                runCatching { client.close() }
                runCatching { upstream?.close() }
            }
        }

        fun close() {
            active.set(false)
            runCatching { serverSock.close() }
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
        val startupStartedNs = System.nanoTime()
        isRunning.set(true)
        verifiedExitIp = null
        lastErrorMessage = null
        LogRepository.i(
            "[WgExit] Layer-2 startup started (endpoint=${config.endpoint}, sing-box candidate=${binaryPath != null}, Layer-1=$primarySocksHost:$primarySocksPort)",
            "WgExit"
        )

        if (!config.isValid()) {
            lastErrorMessage = "Invalid WireGuard config: check PrivateKey, PublicKey, Address, and Endpoint (host:port)"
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

            // Keep the raw binary path for locating sibling libaether.so, but only run sing-box
            // when its own executable reports the exact schema version required by these configs.
            val rawSingBoxBin = binaryPath?.takeIf { File(it).exists() } ?: findSingBoxBinary()
            val singBoxBin = rawSingBoxBin?.takeIf { isSupportedSingBoxRuntime(it) }
            if (rawSingBoxBin != null && singBoxBin == null) {
                LogRepository.w("[WgExit] sing-box binary is missing, unexecutable, or not a supported pinned runtime (1.14.4/1.14.7/1.14.9); disabling Sing-box methods and retaining native Aether fallback", "WgExit")
            }
            val aetherBin = findAetherBinary(rawSingBoxBin, workDir)

            val parsedEndpoint = WireGuardConfigParser.parseEndpointHostPort(config.endpoint)
            if (parsedEndpoint == null) {
                lastErrorMessage = "Invalid WireGuard Endpoint format: ${config.endpoint}"
                LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                isRunning.set(false)
                return false
            }
            val endpointHostRaw = parsedEndpoint.first
            val configuredPort = parsedEndpoint.second
            val endpointHost = resolveEndpointHostIfNeeded(endpointHostRaw)

            val rawAddrs = WireGuardConfigParser.extractAddressesFromRaw(config.rawConfig)
            val v4 = config.addressV4.trim().ifBlank { rawAddrs.first.joinToString(", ") }
            val v6 = config.addressV6.trim().ifBlank { rawAddrs.second.joinToString(", ") }
            if (v4.isBlank() && v6.isBlank()) {
                lastErrorMessage = "WireGuard profile is missing Interface Address (IPv4/IPv6)"
                LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                isRunning.set(false)
                return false
            }

            val psk = config.presharedKey.trim().ifBlank {
                WireGuardConfigParser.extractPresharedKeyFromRaw(config.rawConfig)
            }
            val allowedV4 = config.allowedIpsV4.trim().ifBlank { "0.0.0.0/0" }
            val allowedV6 = config.allowedIpsV6.trim()
            val keepalive = config.persistentKeepalive.coerceIn(0, 300)
            // Keep bridged Proton UDP-over-SOCKS5 NAT mappings alive even if the raw config uses 0 or >15s.
            val bridgedKeepalive = if (!allowDirectWarpFallback) {
                if (keepalive <= 0) 12 else keepalive.coerceIn(5, 15)
            } else {
                keepalive
            }

            val candidatePorts = listOf(configuredPort, 443, 51820, 88, 4500, 53).distinct()
            val layer1Ready = isPortListening(primarySocksHost, primarySocksPort)
            if (!layer1Ready && !allowDirectWarpFallback) {
                lastErrorMessage = "Layer-1 Aether proxy ($primarySocksHost:$primarySocksPort) is not ready; chained WireGuard requires an active Layer-1 tunnel"
                LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                stopInternalSync()
                return false
            }

            // =========================================================================
            // METHOD 1A: Sing-box 1.14.x Endpoints + LocalSocks5UdpBridge (0.0.0.0:0 UDP ASSOCIATE)
            // =========================================================================
            if (isRunning.get() && layer1Ready && singBoxBin != null) {
                val m1Ports = if (forceIpv4ExitDns) listOf(configuredPort) else candidatePorts.take(2)
                for (tryPort in m1Ports) {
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
                            "[WgExit] Method 1A: Chaining Sing-box WireGuard endpoint ($endpointHost:$tryPort via UDP bridge 127.0.0.1:${bridge.listenPort}, MTU=$INNER_WG_SAFE_MTU) over Layer-1 SOCKS5 ($primarySocksHost:$primarySocksPort)...",
                            "WgExit"
                        )
                        val bridgeJson = buildSingBoxBridgedProtonConfig(
                            listenPort = localListenPort,
                            bridgeHost = "127.0.0.1",
                            bridgePort = bridge.listenPort,
                            v4 = v4,
                            v6 = v6,
                            privateKey = config.privateKey.trim(),
                            publicKey = config.publicKey.trim(),
                            presharedKey = psk,
                            allowedIpsV4 = allowedV4,
                            allowedIpsV6 = allowedV6,
                            keepalive = bridgedKeepalive,
                            mtu = INNER_WG_SAFE_MTU,
                            dnsServers = config.dns
                        )
                        val m1File = File(workDir, "singbox-wg-m1a.json")
                        m1File.writeText(bridgeJson)
                        configFile = m1File

                        if (launchAndVerifyProcess(listOf(singBoxBin, "run", "-c", m1File.absolutePath), workDir, waitMs = 13_000L)) {
                            LogRepository.i(
                                "[WgExit] Method 1A connected! ProtonVPN exit verified via Sing-box Endpoint + 0.0.0.0:0 SOCKS5 UDP bridge ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                                "WgExit"
                            )
                            LogRepository.i("[WgExit] Layer-2 startup completed via Method 1A in ${elapsedMs(startupStartedNs)}ms", "WgExit")
                            return true
                        }
                        runCatching { bridge.close() }
                        socksUdpBridge = null
                    }
                }
            }

            if (!isRunning.get()) return false

            // =========================================================================
            // METHOD 1B: Sing-box 1.14.x Endpoints + buildSingBoxSocksDetourConfig via LocalSocks5UdpAssociateNormalizer
            // =========================================================================
            if (isRunning.get() && layer1Ready && singBoxBin != null) {
                runCatching { socksNormalizer?.close() }
                val normalizer = LocalSocks5UdpAssociateNormalizer(primarySocksHost, primarySocksPort).also {
                    it.start()
                    socksNormalizer = it
                }
                val tryPort = configuredPort
                LogRepository.i(
                    "[WgExit] Method 1B: Chaining Sing-box WireGuard endpoint ($endpointHost:$tryPort, detour=aether-socks-out via normalizer 127.0.0.1:${normalizer.listenPort})...",
                    "WgExit"
                )
                val detourJson = buildSingBoxSocksDetourConfig(
                    listenPort = localListenPort,
                    primarySocksHost = "127.0.0.1",
                    primarySocksPort = normalizer.listenPort,
                    endpointHost = endpointHost,
                    endpointPort = tryPort,
                    v4 = v4,
                    v6 = v6,
                    privateKey = config.privateKey.trim(),
                    publicKey = config.publicKey.trim(),
                    presharedKey = psk,
                    allowedIpsV4 = allowedV4,
                    allowedIpsV6 = allowedV6,
                    keepalive = bridgedKeepalive,
                    mtu = INNER_WG_SAFE_MTU,
                    dnsServers = config.dns
                )
                val m1bFile = File(workDir, "singbox-wg-m1b.json")
                m1bFile.writeText(detourJson)
                configFile = m1bFile

                if (launchAndVerifyProcess(listOf(singBoxBin, "run", "-c", m1bFile.absolutePath), workDir, waitMs = 12_000L)) {
                    LogRepository.i(
                        "[WgExit] Method 1B connected! ProtonVPN exit verified via Sing-box Endpoint detour ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                        "WgExit"
                    )
                    LogRepository.i("[WgExit] Layer-2 startup completed via Method 1B in ${elapsedMs(startupStartedNs)}ms", "WgExit")
                    return true
                }
                runCatching { normalizer.close() }
                socksNormalizer = null
            }

            if (!isRunning.get()) return false

            // =========================================================================
            // METHOD 2: Native Dual-Aether Chain (libaether.so --wg --noize off --upstream socks5://127.0.0.1:2020)
            // =========================================================================
            if (isRunning.get() && layer1Ready && aetherBin != null) {
                val protonDir = File(workDir, "proton_wg").apply { mkdirs() }
                val primaryV4 = v4.split(',').firstOrNull()?.trim()?.substringBefore('/')?.ifBlank { "10.2.0.2" } ?: "10.2.0.2"
                val primaryV6 = v6.split(',').firstOrNull()?.trim()?.substringBefore('/')?.ifBlank { "2606:4700:110::2" } ?: "2606:4700:110::2"
                for (tryPort in (if (forceIpv4ExitDns) listOf(configuredPort) else candidatePorts.take(2))) {
                    if (!isRunning.get()) return false
                    val protonToml = File(protonDir, "proton.toml")
                    protonDir.listFiles()?.forEach { f ->
                        if (f.name.contains("lastconn") || f.name.endsWith(".corrupt")) runCatching { f.delete() }
                    }
                    val pskLine = if (psk.isNotBlank()) "\nwg_preshared_key = \"$psk\"" else ""
                    protonToml.writeText(
                        """
                        device_id = "${UUID.randomUUID()}"
                        access_token = "${UUID.randomUUID()}"
                        ipv4 = "$primaryV4"
                        ipv6 = "$primaryV6"
                        wg_private_key = "${config.privateKey.trim()}"
                        wg_peer_public_key = "${config.publicKey.trim()}"$pskLine
                        assigned_endpoint = "$endpointHost:$tryPort"
                        client_id = "AAAA"
                        """.trimIndent()
                    )
                    LogRepository.i(
                        "[WgExit] Method 2: Chaining native Layer-2 Aether core ($endpointHost:$tryPort, noize=off) via --upstream socks5://$primarySocksHost:$primarySocksPort...",
                        "WgExit"
                    )
                    val effectiveKeepalive = (if (keepalive > 0) keepalive else 20).coerceIn(5, 20)
                    val staleSecs = io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor.computeWgStaleSecs(
                        keepaliveEnabled = true,
                        keepaliveSecs = effectiveKeepalive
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
                        "--keepalive", "$effectiveKeepalive"
                    )
                    val envMap = mapOf(
                        "AETHER_REPROVISION" to "0",
                        "AETHER_WG_NO_DATA_CHECK" to "1",
                        "AETHER_NOIZE" to "off",
                        "AETHER_WG_KEEPALIVE" to "$effectiveKeepalive",
                        "AETHER_WG_STALE_SECS" to "$staleSecs"
                    )
                    if (launchAndVerifyProcess(cmd, protonDir, waitMs = 11_000L, extraEnv = envMap)) {
                        LogRepository.i(
                            "[WgExit] Method 2 connected! ProtonVPN exit verified via native Aether --upstream chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                            "WgExit"
                        )
                        LogRepository.i("[WgExit] Layer-2 startup completed via Method 2 in ${elapsedMs(startupStartedNs)}ms", "WgExit")
                        return true
                    }
                }
            }

            if (!isRunning.get()) return false

            // =========================================================================
            // METHOD 3: Sing-box 1.14.x Dual-Endpoint Wire-to-Wire (ONLY when explicit allowDirectWarpFallback=true)
            // Never run silently in chained mode because Layer-1 Aether hops are mandatory.
            // =========================================================================
            if (allowDirectWarpFallback && isRunning.get() && singBoxBin != null) {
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

                for (tryPort in (if (forceIpv4ExitDns) listOf(configuredPort) else candidatePorts.take(2))) {
                    if (!isRunning.get()) return false
                    LogRepository.i(
                        "[WgExit] Method 3: Chaining Sing-box Dual Endpoints warp-out (${warpIdentity.endpoint}:${warpIdentity.port} via relay:${relay.listenPort}, MTU=1280) -> proton-out ($endpointHost:$tryPort, MTU=$INNER_WG_SAFE_MTU)...",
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
                        presharedKey = psk,
                        allowedIpsV4 = allowedV4,
                        allowedIpsV6 = allowedV6,
                        keepalive = keepalive,
                        mtu = INNER_WG_SAFE_MTU,
                        warpIdentity = relayedWarpIdentity,
                        includeTunInbound = false,
                        dnsServers = config.dns
                    )
                    val stage3File = File(workDir, "singbox-wg-w2w.json")
                    stage3File.writeText(w2wJson)
                    configFile = stage3File

                    if (launchAndVerifyProcess(listOf(singBoxBin, "run", "-c", stage3File.absolutePath), workDir, waitMs = 6_500L)) {
                        LogRepository.i(
                            "[WgExit] Method 3 connected! ProtonVPN exit verified via Sing-box Dual-Endpoint Wire-to-Wire chain ($endpointHost:$tryPort -> Exit IP: $verifiedExitIp)",
                            "WgExit"
                        )
                        LogRepository.i("[WgExit] Layer-2 startup completed via Method 3 in ${elapsedMs(startupStartedNs)}ms", "WgExit")
                        return true
                    }
                }
            }

            lastErrorMessage = if (!layer1Ready) {
                "Layer-1 Aether proxy ($primarySocksHost:$primarySocksPort) did not stay reachable for ProtonVPN WireGuard ($endpointHost)."
            } else {
                "ProtonVPN WireGuard Layer-2 handshake failed across chained methods ($endpointHost) while Layer-1 proxy ($primarySocksHost:$primarySocksPort) was active. Verify your Proton WireGuard profile keys and endpoint."
            }
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            LogRepository.w("[WgExit] Layer-2 startup exhausted eligible methods after ${elapsedMs(startupStartedNs)}ms", "WgExit")
            stopInternalSync()
            false
        } catch (e: Exception) {
            lastErrorMessage = "Layer-2 WireGuard exception: ${e.message}"
            LogRepository.w("[WgExit] Layer-2 startup aborted after ${elapsedMs(startupStartedNs)}ms", "WgExit")
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            stopInternalSync()
            false
        }
    }

    private fun elapsedMs(startedNs: Long): Long =
        ((System.nanoTime() - startedNs).coerceAtLeast(0L) / 1_000_000L)

    private fun runSingBoxCheck(singBoxBin: String, configPath: String, workDir: File): String? {
        return runCatching {
            val checkProc = ProcessBuilder(singBoxBin, "check", "-c", configPath)
                .directory(workDir)
                .redirectErrorStream(true)
                .start()
            val finished = checkProc.waitFor(4, TimeUnit.SECONDS)
            if (!finished) {
                checkProc.destroyForcibly()
                return "sing-box check timed out after 4s"
            }
            val output = checkProc.inputStream.bufferedReader().use { it.readText().trim() }
            if (checkProc.exitValue() == 0) {
                null
            } else {
                "exit=${checkProc.exitValue()}${if (output.isNotEmpty()) ": $output" else ""}"
            }
        }.getOrElse { e ->
            "exception ${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun launchAndVerifyProcess(
        cmd: List<String>,
        workDir: File,
        waitMs: Long,
        extraEnv: Map<String, String> = emptyMap()
    ): Boolean {
        val attemptStartedNs = System.nanoTime()
        val exeName = File(cmd.firstOrNull().orEmpty()).name
        LogRepository.i("[WgExit] Starting $exeName candidate (verification budget=${waitMs}ms)", "WgExit")
        return try {
            stopChildProcessOnly()
            if (!isRunning.get()) return false
            if (cmd.size >= 4 && exeName.contains("sing-box", ignoreCase = true) && cmd[1] == "run" && cmd[2] == "-c") {
                val checkStartedNs = System.nanoTime()
                val checkFailure = runSingBoxCheck(cmd[0], cmd[3], workDir)
                val checkElapsedMs = elapsedMs(checkStartedNs)
                if (checkFailure != null) {
                    LogRepository.w("[WgExit] $exeName configuration check failed after ${checkElapsedMs}ms: $checkFailure", "WgExit")
                    lastErrorMessage = "sing-box config validation failed ($checkFailure)"
                    LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                    return false
                }
                LogRepository.i("[WgExit] $exeName configuration check passed in ${checkElapsedMs}ms", "WgExit")
            }
            val pb = ProcessBuilder(cmd)
            pb.directory(workDir)
            if (extraEnv.isNotEmpty()) {
                pb.environment().putAll(extraEnv)
            }
            pb.redirectErrorStream(true)
            val proc = pb.start()
            process = proc

            val recentLines = java.util.Collections.synchronizedList(mutableListOf<String>())
            logThread = Thread({
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            synchronized(recentLines) {
                                if (recentLines.size >= 15) recentLines.removeAt(0)
                                recentLines.add(line)
                            }
                            if (line.contains("ERROR", ignoreCase = true) || line.contains("FATAL", ignoreCase = true) || line.contains("[-]", ignoreCase = true)) {
                                LogRepository.e("[WgExitCore] $line", "WgExit")
                            } else {
                                LogRepository.i("[WgExitCore] $line", "WgExit")
                            }
                        }
                    }
                } catch (_: Exception) {}
            }, "WgExit-Logger").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + waitMs
            var nextProbeAt = 0L
            var lastProbeSummary = "local SOCKS listener did not become ready"
            while (isRunning.get() && System.currentTimeMillis() < deadline) {
                if (!proc.isAlive) {
                    runCatching { logThread?.join(400) }
                    val exitCode = runCatching { proc.exitValue() }.getOrNull()
                    val tail = synchronized(recentLines) { recentLines.takeLast(5).joinToString(" | ") }
                    lastErrorMessage = "$exeName exited early (exitCode=$exitCode)${if (tail.isNotEmpty()) ": $tail" else ""}"
                    LogRepository.e("[WgExit] Child process exited before exit-IP verification (exitCode=$exitCode, command=$exeName, tail=$tail)", "WgExit")
                    return false
                }
                val now = System.currentTimeMillis()
                if (now >= nextProbeAt && isPortListening("127.0.0.1", localListenPort)) {
                    nextProbeAt = now + 1000L
                    val probe = probeExitViaSocks(localListenPort)
                    if (probe != null && probe.ip.isNotBlank() && !probe.ip.startsWith("104.28.") &&
                        !probe.country.equals("IR", ignoreCase = true) && probe.country.length == 2) {
                        unhealthyNotified.set(false)
                        val prevIp = verifiedExitIp
                        verifiedExitIp = probe.ip
                        if (prevIp != probe.ip) {
                            runCatching {
                                IpInfoRepository.updateFromExitLine(probe.ip, probe.country, "ProtonWG")
                            }
                        }
                        LogRepository.i("[WgExit] Exit verification passed through local SOCKS: ${probe.ip} (${probe.country}); candidate elapsed=${elapsedMs(attemptStartedNs)}ms", "WgExit")
                        return true
                    }
                    lastProbeSummary = "exit probe returned no valid non-primary exit IP"
                }
                Thread.sleep(120)
            }
            if (proc.isAlive) {
                lastErrorMessage = "$exeName stayed alive on port $localListenPort but Layer-2 exit verification timed out ($lastProbeSummary)"
                LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
                LogRepository.w("[WgExit] $exeName verification candidate elapsed=${elapsedMs(attemptStartedNs)}ms", "WgExit")
            }
            false
        } catch (e: Exception) {
            lastErrorMessage = "Child launch/verification exception (${e.javaClass.simpleName}): ${e.message}"
            LogRepository.e("[WgExit] $lastErrorMessage", "WgExit")
            LogRepository.w("[WgExit] $exeName launch candidate aborted after ${elapsedMs(attemptStartedNs)}ms", "WgExit")
            false
        }
    }

    private fun formatJsonStringList(csv: String, isV6: Boolean? = null): List<String> {
        return csv.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { item ->
                if (isV6 != null) {
                    WireGuardConfigParser.normalizeCidr(item, isV6)
                } else {
                    WireGuardConfigParser.normalizeCidr(item, WireGuardConfigParser.isIpv6Address(item))
                }
            }
    }

    /**
     * Generates Sing-box 1.14.x compliant configuration for Method 1A:
     * Uses top-level `"endpoints": [{ "type": "wireguard", ... }]` and typed `"dns"` servers (`"type": "tcp"`).
     */
    private data class SingBoxWgSpec(
        val addressJson: String,
        val allowedJson: String,
        val includeV6: Boolean,
        val dnsServersJson: String,
        val dnsStrategyLine: String,
        val defaultResolverTag: String,
        val pskField: String,
        val keepaliveField: String
    )

    private fun prepareWireGuardSingBoxSpec(
        v4: String,
        v6: String,
        allowedIpsV4: String,
        allowedIpsV6: String,
        dnsServers: String,
        presharedKey: String,
        keepalive: Int
    ): SingBoxWgSpec {
        val addresses = mutableListOf<String>()
        addresses.addAll(formatJsonStringList(v4, isV6 = false))
        val includeV6 = !forceIpv4ExitDns && v6.isNotBlank() && allowedIpsV6.isNotBlank()
        if (v6.isNotBlank() && !forceIpv4ExitDns) {
            addresses.addAll(formatJsonStringList(v6, isV6 = true))
        }
        val addressJson = addresses.joinToString(", ") { "\"$it\"" }

        val allowed = mutableListOf<String>()
        allowed.addAll(formatJsonStringList(allowedIpsV4.ifBlank { "0.0.0.0/0" }, isV6 = false))
        if (includeV6) {
            allowed.addAll(formatJsonStringList(allowedIpsV6, isV6 = true))
        }
        val allowedJson = allowed.distinct().joinToString(", ") { "\"$it\"" }
        val dnsStrategyLine = if (forceIpv4ExitDns || !includeV6) ",\n            \"strategy\": \"ipv4_only\"" else ""

        val customDnsIps = dnsServers.split(",", ";", " ", "\n")
            .map { it.trim().substringBefore('/') }
            .filter { it.isNotEmpty() }
            .filter { ip ->
                val isV4 = ip.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
                val isV6 = ip.contains(':') && !ip.contains(' ')
                (isV4 || (includeV6 && isV6)) && ip != "1.1.1.1" && ip != "8.8.8.8"
            }
            .distinct()
            .take(2)

        val serverEntries = mutableListOf<String>()
        var defaultTag = "dns-cf-tcp"
        customDnsIps.forEachIndexed { idx, dnsIp ->
            val udpTag = "dns-wg-udp-$idx"
            val tcpTag = "dns-wg-tcp-$idx"
            if (idx == 0) defaultTag = udpTag
            serverEntries.add(
                """
              {
                "type": "udp",
                "tag": "$udpTag",
                "server": "$dnsIp",
                "server_port": 53,
                "detour": "proton-out"
              }
                """.trimIndent()
            )
            serverEntries.add(
                """
              {
                "type": "tcp",
                "tag": "$tcpTag",
                "server": "$dnsIp",
                "server_port": 53,
                "detour": "proton-out"
              }
                """.trimIndent()
            )
        }
        serverEntries.add(
            """
              {
                "type": "tcp",
                "tag": "dns-cf-tcp",
                "server": "1.1.1.1",
                "server_port": 53,
                "detour": "proton-out"
              }
            """.trimIndent()
        )
        serverEntries.add(
            """
              {
                "type": "tcp",
                "tag": "dns-google-tcp",
                "server": "8.8.8.8",
                "server_port": 53,
                "detour": "proton-out"
              }
            """.trimIndent()
        )

        val pskField = if (presharedKey.isNotBlank()) ",\n                  \"pre_shared_key\": \"${presharedKey.trim()}\"" else ""
        val keepaliveField = if (keepalive > 0) ",\n                  \"persistent_keepalive_interval\": $keepalive" else ""

        return SingBoxWgSpec(
            addressJson = addressJson,
            allowedJson = allowedJson,
            includeV6 = includeV6,
            dnsServersJson = serverEntries.joinToString(",\n"),
            dnsStrategyLine = dnsStrategyLine,
            defaultResolverTag = defaultTag,
            pskField = pskField,
            keepaliveField = keepaliveField
        )
    }

    fun buildSingBoxBridgedProtonConfig(
        listenPort: Int,
        bridgeHost: String,
        bridgePort: Int,
        v4: String,
        v6: String = "",
        privateKey: String,
        publicKey: String,
        presharedKey: String = "",
        allowedIpsV4: String = "0.0.0.0/0",
        allowedIpsV6: String = "",
        keepalive: Int = 25,
        mtu: Int = INNER_WG_SAFE_MTU,
        dnsServers: String = ""
    ): String {
        val spec = prepareWireGuardSingBoxSpec(v4, v6, allowedIpsV4, allowedIpsV6, dnsServers, presharedKey, keepalive)
        // Profiles without a local IPv6 address must reject IPv6 destinations inside the exit tunnel.
        // This prevents attempts to use the WireGuard endpoint without an IPv6 interface address.
        val ipv6RouteRules = if (spec.includeV6) "[]" else """[{"ip_version":6,"action":"reject"}]"""
        return """
        {
          "log": {
            "level": "info",
            "timestamp": true
          },
          "dns": {
            "servers": [
${spec.dnsServersJson}
            ]${spec.dnsStrategyLine},
            "final": "${spec.defaultResolverTag}"
          },
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": $listenPort
            },
            {
              "type": "http",
              "tag": "http-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": ${listenPort - 1}
            }
          ],
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "proton-out",
              "system": false,
              "mtu": $mtu,
              "connect_timeout": "6s",
              "address": [${spec.addressJson}],
              "private_key": "$privateKey",
              "peers": [
                {
                  "address": "$bridgeHost",
                  "port": $bridgePort,
                  "public_key": "$publicKey"${spec.pskField},
                  "allowed_ips": [${spec.allowedJson}]${spec.keepaliveField}
                }
              ]
            }
          ],
          "outbounds": [
            {
              "type": "direct",
              "tag": "direct"
            }
          ],
          "route": {
            "rules": $ipv6RouteRules,
            "default_domain_resolver": "${spec.defaultResolverTag}",
            "final": "proton-out"
          }
        }
        """.trimIndent()
    }

    /**
     * Generates Sing-box 1.14.x compliant configuration for Method 1B:
     * Uses top-level `"endpoints"` with `"detour": "aether-socks-out"` and typed `"dns"` servers.
     */
    fun buildSingBoxSocksDetourConfig(
        listenPort: Int,
        primarySocksHost: String,
        primarySocksPort: Int,
        endpointHost: String,
        endpointPort: Int,
        v4: String,
        v6: String = "",
        privateKey: String,
        publicKey: String,
        presharedKey: String = "",
        allowedIpsV4: String = "0.0.0.0/0",
        allowedIpsV6: String = "",
        keepalive: Int = 25,
        mtu: Int = INNER_WG_SAFE_MTU,
        dnsServers: String = ""
    ): String {
        val spec = prepareWireGuardSingBoxSpec(v4, v6, allowedIpsV4, allowedIpsV6, dnsServers, presharedKey, keepalive)
        // Profiles without a local IPv6 address must reject IPv6 destinations inside the exit tunnel.
        // This prevents attempts to use the WireGuard endpoint without an IPv6 interface address.
        val ipv6RouteRules = if (spec.includeV6) "[]" else """[{"ip_version":6,"action":"reject"}]"""
        return """
        {
          "log": {
            "level": "info",
            "timestamp": true
          },
          "dns": {
            "servers": [
${spec.dnsServersJson}
            ]${spec.dnsStrategyLine},
            "final": "${spec.defaultResolverTag}"
          },
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": $listenPort
            },
            {
              "type": "http",
              "tag": "http-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": ${listenPort - 1}
            }
          ],
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "proton-out",
              "system": false,
              "detour": "aether-socks-out",
              "mtu": $mtu,
              "connect_timeout": "6s",
              "address": [${spec.addressJson}],
              "private_key": "$privateKey",
              "peers": [
                {
                  "address": "$endpointHost",
                  "port": $endpointPort,
                  "public_key": "$publicKey"${spec.pskField},
                  "allowed_ips": [${spec.allowedJson}]${spec.keepaliveField}
                }
              ]
            }
          ],
          "outbounds": [
            {
              "type": "socks",
              "tag": "aether-socks-out",
              "server": "$primarySocksHost",
              "server_port": $primarySocksPort,
              "version": "5",
              "connect_timeout": "6s"
            },
            {
              "type": "direct",
              "tag": "direct"
            }
          ],
          "route": {
            "rules": $ipv6RouteRules,
            "default_domain_resolver": "${spec.defaultResolverTag}",
            "final": "proton-out"
          }
        }
        """.trimIndent()
    }

    /**
     * Generates Sing-box 1.14.x compliant Dual-Endpoint Wire-to-Wire configuration for Method 3:
     * Both `warp-out` and `proton-out` (with `"detour": "warp-out"`) are defined under top-level `"endpoints"`.
     */
    fun buildSingBoxConfig(
        listenPort: Int,
        endpointHost: String,
        endpointPort: Int,
        v4: String,
        v6: String,
        privateKey: String,
        publicKey: String,
        presharedKey: String = "",
        allowedIpsV4: String = "0.0.0.0/0",
        allowedIpsV6: String = "",
        keepalive: Int = 25,
        mtu: Int = INNER_WG_SAFE_MTU,
        warpIdentity: WarpIdentity,
        includeTunInbound: Boolean = false,
        dnsServers: String = ""
    ): String {
        val spec = prepareWireGuardSingBoxSpec(v4, v6, allowedIpsV4, allowedIpsV6, dnsServers, presharedKey, keepalive)
        // Profiles without a local IPv6 address must reject IPv6 destinations inside the exit tunnel.
        // This prevents attempts to use the WireGuard endpoint without an IPv6 interface address.
        val ipv6RouteRules = if (spec.includeV6) "[]" else """[{"ip_version":6,"action":"reject"}]"""

        val tunInboundBlock = if (includeTunInbound) {
            """
            {
              "type": "tun",
              "tag": "tun-in",
              "interface_name": "aether-tun0",
              "address": ["172.19.0.1/30"],
              "mtu": 1120,
              "auto_route": true,
              "strict_route": true,
              "stack": "system"
            },
            """.trimIndent()
        } else ""

        val warpV4 = WireGuardConfigParser.normalizeCidr(warpIdentity.ipv4, isV6 = false)

        return """
        {
          "log": {
            "level": "info",
            "timestamp": true
          },
          "dns": {
            "servers": [
${spec.dnsServersJson}
            ]${spec.dnsStrategyLine},
            "final": "${spec.defaultResolverTag}"
          },
          "inbounds": [
            $tunInboundBlock
            {
              "type": "socks",
              "tag": "socks-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": $listenPort
            },
            {
              "type": "http",
              "tag": "http-wg-exit-in",
              "listen": "127.0.0.1",
              "listen_port": ${listenPort - 1}
            }
          ],
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "warp-out",
              "system": false,
              "mtu": 1280,
              "connect_timeout": "6s",
              "address": ["$warpV4"],
              "private_key": "${warpIdentity.privateKey}",
              "peers": [
                {
                  "address": "${warpIdentity.endpoint}",
                  "port": ${warpIdentity.port},
                  "public_key": "${warpIdentity.publicKey}",
                  "allowed_ips": ["0.0.0.0/0"],
                  "reserved": [${warpIdentity.reserved.joinToString(", ")}]${spec.keepaliveField}
                }
              ]
            },
            {
              "type": "wireguard",
              "tag": "proton-out",
              "system": false,
              "detour": "warp-out",
              "mtu": $mtu,
              "connect_timeout": "6s",
              "address": [${spec.addressJson}],
              "private_key": "$privateKey",
              "peers": [
                {
                  "address": "$endpointHost",
                  "port": $endpointPort,
                  "public_key": "$publicKey"${spec.pskField},
                  "allowed_ips": [${spec.allowedJson}]${spec.keepaliveField}
                }
              ]
            }
          ],
          "outbounds": [
            {
              "type": "direct",
              "tag": "direct"
            }
          ],
          "route": {
            "rules": $ipv6RouteRules,
            "default_domain_resolver": "${spec.defaultResolverTag}",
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
        val norm = socksNormalizer
        socksNormalizer = null
        val relay = warpUdpRelay
        warpUdpRelay = null
        val lt = logThread
        logThread = null
        Thread({
            runCatching { bridge?.close() }
            runCatching { norm?.close() }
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
        runCatching { socksNormalizer?.close() }
        socksNormalizer = null
        runCatching { warpUdpRelay?.close() }
        warpUdpRelay = null
    }

    private fun notifyUnhealthy(reason: String) {
        lastErrorMessage = reason
        if (isRunning.get() && unhealthyNotified.compareAndSet(false, true)) {
            LogRepository.w("[WgExit] Chain marked unhealthy: $reason", "WgExit")
            onUnhealthy?.invoke(reason)
        }
    }

    fun isConnected(): Boolean =
        isRunning.get() && process?.isAlive == true && !verifiedExitIp.isNullOrBlank()

    fun isHealthy(): Boolean {
        if (!isRunning.get() || process?.isAlive != true || verifiedExitIp.isNullOrBlank()) return false
        if (!isPortListening("127.0.0.1", localListenPort)) return false
        val bridge = socksUdpBridge
        if (bridge != null && !bridge.isBridgeHealthy()) return false
        if (!allowDirectWarpFallback && warpUdpRelay == null && !isPortListening(primarySocksHost, primarySocksPort)) {
            return false
        }
        return true
    }

    /** Verifies real Layer-2 egress, not merely that the child process and local port are alive. */
    fun verifyDataPlane(timeoutMs: Int = 4500): Boolean {
        if (!isHealthy()) return false
        val probe = probeExitViaSocks(localListenPort, timeoutMs.coerceIn(2000, 6500)) ?: return false
        val validExit = probe.ip.isNotBlank() &&
            !probe.ip.startsWith("104.28.") &&
            !probe.country.equals("IR", ignoreCase = true) && probe.country.length == 2
        if (validExit) {
            val prevIp = verifiedExitIp
            verifiedExitIp = probe.ip
            if (prevIp != probe.ip) {
                runCatching { IpInfoRepository.updateFromExitLine(probe.ip, probe.country, "ProtonWG") }
            }
        }
        return validExit
    }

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
                val b = WireGuardCrypto.decodeBase64(clientId)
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
                            val parsed = WireGuardConfigParser.parseEndpointHostPort(v, 2408)
                            if (parsed != null && !isCloudflareWarpIp(endpoint) && isCloudflareWarpIp(parsed.first)) {
                                endpoint = parsed.first
                                port = parsed.second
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
                                val bytes = WireGuardCrypto.decodeBase64(v)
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

    private fun isSupportedSingBoxRuntime(path: String): Boolean {
        val file = File(path)
        if (!file.isFile || !file.canExecute()) {
            LogRepository.w("[WgExit] sing-box candidate is not an executable file: $path", "WgExit")
            return false
        }
        val cacheKey = "${file.absolutePath}|${file.length()}|${file.lastModified()}"
        singBoxVersionCache[cacheKey]?.let { return it }
        return try {
            val process = ProcessBuilder(file.absolutePath, "version").redirectErrorStream(true).start()
            val finished = process.waitFor(4, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                LogRepository.w("[WgExit] sing-box version command timed out: $path", "WgExit")
                return false
            }
            val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
            val version = Regex("""(?i)sing-box\s+version\s+([0-9]+\.[0-9]+\.[0-9]+)""")
                .find(output)?.groupValues?.getOrNull(1)
            LogRepository.i("[WgExit] Runtime sing-box version=${version ?: "unrecognized"}; required=1.14.4/1.14.7/1.14.9; path=$path", "WgExit")
            val valid = process.exitValue() == 0 && isSupportedWireGuardSingBoxVersion(version.orEmpty())
            if (valid) singBoxVersionCache[cacheKey] = true
            valid
        } catch (e: Exception) {
            LogRepository.w("[WgExit] Could not verify sing-box runtime version at $path: ${e.javaClass.simpleName}: ${e.message}", "WgExit")
            false
        }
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

    private fun probeExitViaSocks(socksPort: Int, timeoutMs: Int = 8500): ExitProbeResult? {
        if (!isRunning.get()) return null
        val host = "www.cloudflare.com"
        try {
            Socket().use { proxySocket ->
                proxySocket.soTimeout = timeoutMs
                proxySocket.tcpNoDelay = true
                proxySocket.connect(InetSocketAddress("127.0.0.1", socksPort), timeoutMs.coerceAtMost(2500))
                val input = DataInputStream(proxySocket.getInputStream())
                val output = proxySocket.getOutputStream()

                // RFC 1928 greeting: no-authentication only.
                output.write(byteArrayOf(0x05, 0x01, 0x00))
                output.flush()
                val authVersion = input.readUnsignedByte()
                val authMethod = input.readUnsignedByte()
                if (authVersion != 0x05 || authMethod != 0x00) {
                    throw java.io.IOException("SOCKS5 auth negotiation failed (version=$authVersion method=$authMethod)")
                }

                // Use ATYP=DOMAIN so DNS resolution occurs inside the exit tunnel and TLS receives a real SNI.
                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                if (hostBytes.isEmpty() || hostBytes.size > 255) throw java.io.IOException("Invalid probe hostname")
                val request = byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) +
                    hostBytes + byteArrayOf(0x01, 0xBB.toByte()) // TCP/443
                output.write(request)
                output.flush()

                val response = ByteArray(4)
                readFully(input, response)
                val version = response[0].toInt() and 0xFF
                val rep = response[1].toInt() and 0xFF
                val atyp = response[3].toInt() and 0xFF
                if (version != 0x05 || rep != 0x00) {
                    throw java.io.IOException("SOCKS5 CONNECT rejected (version=$version REP=$rep ATYP=$atyp)")
                }
                when (atyp) {
                    0x01 -> readFully(input, ByteArray(6))
                    0x03 -> {
                        val boundLength = input.read()
                        if (boundLength < 0) throw EOFException("EOF reading SOCKS5 bound-domain length")
                        readFully(input, ByteArray(boundLength + 2))
                    }
                    0x04 -> readFully(input, ByteArray(18))
                    else -> throw java.io.IOException("SOCKS5 CONNECT returned invalid BND.ATYP=$atyp")
                }

                // Keep platform CA and hostname verification enabled. Never use Trust-All here.
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSocket = factory.createSocket(proxySocket, host, 443, true) as SSLSocket
                sslSocket.use { ssl ->
                    ssl.soTimeout = timeoutMs.coerceAtMost(5000)
                    val parameters = ssl.sslParameters
                    parameters.serverNames = listOf(SNIHostName(host))
                    parameters.endpointIdentificationAlgorithm = "HTTPS"
                    ssl.sslParameters = parameters
                    ssl.startHandshake()

                    val requestText = "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                        "Host: $host\r\n" +
                        "User-Agent: AetherST/2.5.2 (exit-check)\r\n" +
                        "Accept: text/plain\r\n" +
                        "Connection: close\r\n\r\n"
                    ssl.outputStream.write(requestText.toByteArray(Charsets.US_ASCII))
                    ssl.outputStream.flush()

                    val reader = BufferedReader(InputStreamReader(ssl.inputStream, Charsets.US_ASCII))
                    val statusLine = reader.readLine() ?: throw EOFException("HTTPS exit probe returned no status line")
                    val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
                    val headers = mutableMapOf<String, String>()
                    while (true) {
                        val line = reader.readLine() ?: throw EOFException("EOF inside HTTPS exit-probe headers")
                        if (line.isEmpty()) break
                        val colon = line.indexOf(':')
                        if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
                    }
                    if (statusCode !in 200..299) throw java.io.IOException("Cloudflare trace HTTP status=$statusCode")

                    val body = if (headers["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true) {
                        readChunkedAsciiBody(reader)
                    } else {
                        reader.readText()
                    }
                    val ip = Regex("""(?m)^ip=([^\r\n]+)\s*$""").find(body)?.groupValues?.get(1)?.trim().orEmpty()
                    val loc = Regex("""(?m)^loc=([A-Za-z]{2})\s*$""").find(body)?.groupValues?.get(1)?.uppercase().orEmpty()
                    if (ip.isBlank() || loc.length != 2) {
                        throw java.io.IOException("Cloudflare trace body lacked a valid ip/loc (status=$statusCode)")
                    }
                    LogRepository.i("[WgExit] HTTPS exit probe through SOCKS succeeded: $ip ($loc)", "WgExit")
                    return ExitProbeResult(ip = ip, country = loc)
                }
            }
        } catch (e: Exception) {
            LogRepository.w("[WgExit] HTTPS exit probe via SOCKS 127.0.0.1:$socksPort failed: ${e.javaClass.simpleName}: ${e.message}", "WgExit")
        }
        return null
    }

    private fun readChunkedAsciiBody(reader: BufferedReader): String {
        val body = StringBuilder()
        while (true) {
            val sizeLine = reader.readLine() ?: throw EOFException("EOF reading HTTP chunk size")
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16)
                ?: throw java.io.IOException("Invalid HTTP chunk size: $sizeLine")
            if (size == 0) {
                while (true) {
                    val trailer = reader.readLine() ?: break
                    if (trailer.isEmpty()) break
                }
                break
            }
            repeat(size) {
                val ch = reader.read()
                if (ch < 0) throw EOFException("EOF inside HTTP chunk body")
                body.append(ch.toChar())
            }
            val chunkTerminator = reader.readLine()
            if (chunkTerminator == null) throw EOFException("EOF after HTTP chunk")
        }
        return body.toString()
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
        private val singBoxVersionCache = ConcurrentHashMap<String, Boolean>()

        /**
         * Probes WireGuard profiles using UDP (and Layer-1 SOCKS5 UDP ASSOCIATE when active)
         * instead of TCP connect, and never records a timeout as a positive ping.
         */
        fun probeProfilesFast(
            profiles: List<CustomWireGuardConfig>,
            timeoutMs: Int = 1200,
            preferredSocksPort: Int = 2020
        ): List<CustomWireGuardConfig> {
            val valid = profiles.filter { it.isValid() }
            if (valid.isEmpty()) return profiles

            val executor = Executors.newFixedThreadPool(valid.size.coerceIn(1, 8))
            val updated = ConcurrentHashMap<String, Long>()
            val activeSocksPort = listOf(preferredSocksPort, 2020)
                .filter { it in 1..65535 }
                .distinct()
                .firstOrNull { pt ->
                    runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", pt), 120); true } }.getOrDefault(false)
                }

            val futures = valid.map { cfg ->
                executor.submit {
                    val parsed = WireGuardConfigParser.parseEndpointHostPort(cfg.endpoint)
                    if (parsed == null) {
                        updated[cfg.id] = -1L
                        return@submit
                    }
                    val host = parsed.first
                    val port = parsed.second
                    // Real Noise_IK handshake (valid mac1 + encrypted static/timestamp);
                    // the old probe sent random bytes, which every WireGuard server
                    // silently drops, so ping never produced a number.
                    val handshake = WireGuardHandshakeProbe.measure(
                        privateKeyBase64 = cfg.privateKey,
                        peerPublicKeyBase64 = cfg.publicKey,
                        host = host,
                        port = port,
                        timeoutMs = timeoutMs.coerceAtLeast(800),
                        socksPort = activeSocksPort
                    )
                    val ping = if (handshake > 0) {
                        handshake
                    } else if (activeSocksPort != null) {
                        probeWgEndpointOverSocks5Udp("127.0.0.1", activeSocksPort, host, port, timeoutMs)
                    } else {
                        probeWgEndpointDirectUdp(host, port, timeoutMs)
                    }
                    updated[cfg.id] = ping
                }
            }

            for (f in futures) {
                runCatching { f.get(timeoutMs.toLong() + 300, TimeUnit.MILLISECONDS) }
            }
            executor.shutdownNow()

            return profiles.map { p ->
                val newPing = updated[p.id]
                if (newPing != null) p.copy(lastPingMs = newPing) else p
            }
        }

        private fun probeWgEndpointOverSocks5Udp(
            socksHost: String,
            socksPort: Int,
            targetHost: String,
            targetPort: Int,
            timeoutMs: Int
        ): Long {
            var ctrl: Socket? = null
            var udp: DatagramSocket? = null
            return try {
                val ipBytes = InetAddress.getByName(targetHost).address
                if (ipBytes.size != 4) return -1L

                val s = Socket()
                s.soTimeout = timeoutMs
                s.connect(InetSocketAddress(socksHost, socksPort), minOf(500, timeoutMs))
                ctrl = s
                val out = s.getOutputStream()
                val ins = DataInputStream(s.getInputStream())
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                if (ins.read() != 0x05 || ins.read() != 0x00) return -1L

                out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                if (ins.read() != 0x05 || ins.read() != 0x00) return -1L
                ins.read()
                when (ins.read()) {
                    0x01 -> ins.readFully(ByteArray(4))
                    0x03 -> ins.readFully(ByteArray(ins.readUnsignedByte()))
                    0x04 -> ins.readFully(ByteArray(16))
                    else -> return -1L
                }
                val relayPort = ins.readUnsignedShort()
                if (relayPort <= 0) return -1L

                val ds = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
                ds.soTimeout = timeoutMs
                udp = ds

                // Send a 148-byte WireGuard Type-1 Initiation probe wrapped in 10-byte SOCKS5 UDP header
                val pktBytes = ByteArray(10 + 148)
                pktBytes[3] = 0x01
                System.arraycopy(ipBytes, 0, pktBytes, 4, 4)
                pktBytes[8] = ((targetPort ushr 8) and 0xFF).toByte()
                pktBytes[9] = (targetPort and 0xFF).toByte()
                SecureRandom().nextBytes(pktBytes.sliceArray(14 until 158))
                pktBytes[10] = 0x01 // WG Type 1

                val start = System.currentTimeMillis()
                ds.send(DatagramPacket(pktBytes, pktBytes.size, InetSocketAddress(socksHost, relayPort)))
                val rxBuf = ByteArray(512)
                val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
                ds.receive(rxPkt)
                val elapsed = System.currentTimeMillis() - start
                if (rxPkt.length > 10 && elapsed > 0) elapsed else -1L
            } catch (_: Exception) {
                -1L
            } finally {
                runCatching { udp?.close() }
                runCatching { ctrl?.close() }
            }
        }

        private fun probeWgEndpointDirectUdp(targetHost: String, targetPort: Int, timeoutMs: Int): Long {
            return try {
                val targetAddr = InetSocketAddress(InetAddress.getByName(targetHost), targetPort)
                DatagramSocket().use { ds ->
                    ds.soTimeout = timeoutMs
                    val wgProbe = ByteArray(148)
                    SecureRandom().nextBytes(wgProbe)
                    wgProbe[0] = 0x01; wgProbe[1] = 0x00; wgProbe[2] = 0x00; wgProbe[3] = 0x00
                    val start = System.currentTimeMillis()
                    ds.send(DatagramPacket(wgProbe, wgProbe.size, targetAddr))
                    val rx = ByteArray(256)
                    val rxPkt = DatagramPacket(rx, rx.size)
                    ds.receive(rxPkt)
                    val elapsed = System.currentTimeMillis() - start
                    if (rxPkt.length > 0 && elapsed > 0) elapsed else -1L
                }
            } catch (_: Exception) {
                // Do NOT record timeout as a valid ping!
                -1L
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
