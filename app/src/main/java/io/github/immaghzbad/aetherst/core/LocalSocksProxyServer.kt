package io.github.immaghzbad.aetherst.core

import android.net.VpnService
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class LocalSocksProxyServer(
    vpnService: VpnService? = null,
    private val listenHost: String = "127.0.0.1",
    val listenPort: Int = 10808,
    targetHost: String = "127.0.0.1",
    targetPort: Int = 2020,
    private val routingEngine: RoutingEngine? = null
) {
    private val isRunning = AtomicBoolean(false)
    @Volatile private var currentVpnService: VpnService? = vpnService
    @Volatile private var currentTargetHost: String = targetHost
    @Volatile private var currentTargetPort: Int = targetPort
    private var serverSocket: ServerSocket? = null
    private val activeSockets = Collections.synchronizedSet(HashSet<Socket>())
    private val activeUdpSockets = Collections.synchronizedSet(HashSet<DatagramSocket>())
    private val executor = ThreadPoolExecutor(
        16, 1024,
        60L, TimeUnit.SECONDS,
        SynchronousQueue(),
        ThreadFactory { r ->
            Thread(r, "Aether-SockProxy-${r.hashCode().toString(16)}").apply { isDaemon = true }
        },
        ThreadPoolExecutor.AbortPolicy()
    )
    private var mainThread: Thread? = null

    fun updateTarget(host: String, port: Int, vpnService: VpnService? = currentVpnService) {
        currentTargetHost = host
        currentTargetPort = port
        if (vpnService != null) {
            currentVpnService = vpnService
        }
    }

    fun matchesBind(host: String, port: Int): Boolean = listenHost == host && listenPort == port

    fun start(): Boolean {
        if (isRunning.getAndSet(true)) return true
        return try {
            val ss = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName(listenHost), listenPort), 128)
            }
            serverSocket = ss
            mainThread = Thread({
                try {
                    while (isRunning.get()) {
                        val client = serverSocket?.accept() ?: break
                        try {
                            executor.execute {
                                try {
                                    handleRelay(client)
                                } catch (t: Throwable) {
                                    runCatching {
                                        LogRepository.e("[SockProxy] Relay worker failed: ${t.javaClass.simpleName}: ${t.message}")
                                    }
                                }
                            }
                        } catch (_: Exception) {
                            runCatching { client.close() }
                        } catch (t: Throwable) {
                            runCatching {
                                LogRepository.e("[SockProxy] Worker submit failed: ${t.javaClass.simpleName}: ${t.message}")
                            }
                            runCatching { client.close() }
                        }
                    }
                } catch (_: Exception) {
                } catch (t: Throwable) {
                    runCatching {
                        LogRepository.e("[SockProxy] Accept loop failed: ${t.javaClass.simpleName}: ${t.message}")
                    }
                } finally {
                    stop()
                }
            }, "Aether-SockProxy-Accept").apply {
                isDaemon = true
                start()
            }
            true
        } catch (e: Exception) {
            isRunning.set(false)
            LogRepository.e("[SockProxy] Failed to bind $listenHost:$listenPort: ${e.message}")
            false
        }
    }

    private fun handleRelay(clientSocket: Socket) {
        var targetSocket: Socket? = null
        activeSockets.add(clientSocket)
        try {
            if (!isAllowedHotspotClientAddress(clientSocket.inetAddress)) {
                LogRepository.w("[SockProxy] Rejected non-private hotspot client connection from ${clientSocket.inetAddress?.hostAddress}")
                return
            }
            clientSocket.tcpNoDelay = true
            val clientIn = clientSocket.getInputStream()
            val clientOut = clientSocket.getOutputStream()

            val header = ByteArray(2)
            if (readExact(clientIn, header) < 2) return
            if (header[0] != 0x05.toByte()) return
            val nMethods = header[1].toInt() and 0xFF
            val methods = ByteArray(nMethods)
            if (nMethods > 0 && readExact(clientIn, methods) < nMethods) return
            clientOut.write(byteArrayOf(0x05, 0x00))
            clientOut.flush()

            val request = ByteArray(4)
            if (readExact(clientIn, request) < 4) return
            if (request[0] != 0x05.toByte()) return
            val cmd = request[1]
            val atyp = request[3]

            var finalTargetDomain: String?
            var finalTargetIp: String? = null
            var port = 0

            when (atyp) {
                0x01.toByte() -> {
                    val addr = ByteArray(4)
                    if (readExact(clientIn, addr) < 4) return
                    val pBytes = ByteArray(2)
                    if (readExact(clientIn, pBytes) < 2) return
                    port = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
                    finalTargetIp = InetAddress.getByAddress(addr).hostAddress
                    finalTargetDomain = DnsMap.get(finalTargetIp ?: "")
                }
                0x04.toByte() -> {
                    val addr = ByteArray(16)
                    if (readExact(clientIn, addr) < 16) return
                    val pBytes = ByteArray(2)
                    if (readExact(clientIn, pBytes) < 2) return
                    port = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
                    finalTargetIp = InetAddress.getByAddress(addr).hostAddress
                    finalTargetDomain = DnsMap.get(finalTargetIp ?: "")
                }
                0x03.toByte() -> {
                    val len = clientIn.read()
                    if (len <= 0) return
                    val domain = ByteArray(len)
                    if (readExact(clientIn, domain) < len) return
                    val pBytes = ByteArray(2)
                    if (readExact(clientIn, pBytes) < 2) return
                    port = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
                    finalTargetDomain = String(domain, Charsets.UTF_8)
                }
                else -> finalTargetDomain = null
            }

            val cachedDomain = DnsMap.get(finalTargetIp ?: "")
            val domainToMatch = finalTargetDomain ?: cachedDomain
            var routingMode = routingEngine?.resolve(finalTargetIp ?: "", port, domainToMatch, null, null)?.mode
                ?: RoutingMode.TUNNEL

            var peekedData: ByteArray? = null
            var fakeSuccessSent = false

            if (cmd == 0x01.toByte() && routingMode == RoutingMode.TUNNEL && domainToMatch == null && (port == 80 || port == 443)) {
                clientOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                clientOut.flush()
                fakeSuccessSent = true

                clientSocket.soTimeout = 1500
                val buffer = ByteArray(2048)
                val n = runCatching { clientIn.read(buffer) }.getOrDefault(-1)
                clientSocket.soTimeout = 0

                if (n > 0) {
                    val sniffed = TrafficSniffer.sniffDomain(buffer.copyOfRange(0, n), port)
                    if (sniffed != null) {
                        DnsMap.put(finalTargetIp ?: "", sniffed)
                        if (routingEngine != null) {
                            routingMode = routingEngine.resolve(
                                finalTargetIp ?: "",
                                port,
                                null,
                                if (port == 443) sniffed else null,
                                if (port == 80) sniffed else null
                            ).mode
                        }
                        finalTargetDomain = sniffed
                    }
                    peekedData = buffer.copyOfRange(0, n)
                }
            }

            if (routingMode == RoutingMode.BLOCK) {
                if (!fakeSuccessSent) {
                    clientOut.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    clientOut.flush()
                }
                return
            }

            if (routingMode == RoutingMode.DIRECT && cmd == 0x01.toByte()) {
                var directSocket: Socket? = null
                try {
                    directSocket = Socket()
                    activeSockets.add(directSocket)
                    runCatching { currentVpnService?.protect(directSocket) }
                    directSocket.tcpNoDelay = true
                    val destHost = finalTargetIp ?: finalTargetDomain ?: return
                    directSocket.connect(InetSocketAddress(destHost, port), 5000)

                    if (!fakeSuccessSent) {
                        clientOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        clientOut.flush()
                    }

                    val dIn = directSocket.getInputStream()
                    val dOut = directSocket.getOutputStream()

                    if (peekedData != null) {
                        dOut.write(peekedData)
                        dOut.flush()
                    }

                    val t1 = Thread { pipe(dIn, clientOut) { runCatching { clientSocket.shutdownOutput() } } }.apply { isDaemon = true; start() }
                    val t2 = Thread { pipe(clientIn, dOut) { runCatching { directSocket.shutdownOutput() } } }.apply { isDaemon = true; start() }
                    t1.join()
                    t2.join()
                } catch (e: Exception) {
                    if (!fakeSuccessSent) {
                        runCatching {
                            clientOut.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            clientOut.flush()
                        }
                    }
                    LogRepository.w("[SockProxy] DIRECT relay failed target=${finalTargetDomain ?: finalTargetIp}:$port: ${e.localizedMessage}")
                } finally {
                    if (directSocket != null) {
                        activeSockets.remove(directSocket)
                        runCatching { directSocket.close() }
                    }
                }
                return
            }

            val upstreamHost = currentTargetHost
            val upstreamPort = currentTargetPort
            targetSocket = Socket()
            activeSockets.add(targetSocket)
            if (!isLoopbackAddress(upstreamHost)) {
                runCatching { currentVpnService?.protect(targetSocket) }
            }
            targetSocket.tcpNoDelay = true
            try {
                targetSocket.connect(InetSocketAddress(upstreamHost, upstreamPort), 5000)
            } catch (e: Exception) {
                if (!fakeSuccessSent) {
                    runCatching {
                        clientOut.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        clientOut.flush()
                    }
                }
                LogRepository.e("[SockProxy] Failed to connect to upstream SOCKS5 $upstreamHost:$upstreamPort: ${e.message}")
                return
            }

            val targetIn = targetSocket.getInputStream()
            val targetOut = targetSocket.getOutputStream()

            targetOut.write(byteArrayOf(0x05, 0x01, 0x00))
            targetOut.flush()
            val authResponse = ByteArray(2)
            if (readExact(targetIn, authResponse) < 2 || authResponse[1] != 0x00.toByte()) {
                if (!fakeSuccessSent) {
                    runCatching {
                        clientOut.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        clientOut.flush()
                    }
                }
                return
            }

            val modifiedRequest: ByteArray
            if (cmd == 0x03.toByte()) {
                // Request upstream UDP ASSOCIATE with wildcard 0.0.0.0:0 or requested addr
                val addrLen = if (atyp == 0x04.toByte()) 16 else 4
                modifiedRequest = ByteArray(6 + addrLen)
                modifiedRequest[0] = 0x05
                modifiedRequest[1] = 0x03
                modifiedRequest[2] = 0x00
                modifiedRequest[3] = if (addrLen == 16) 0x04 else 0x01
            } else if (finalTargetDomain != null) {
                val db = finalTargetDomain.toByteArray(Charsets.UTF_8)
                modifiedRequest = ByteArray(7 + db.size)
                modifiedRequest[0] = 0x05
                modifiedRequest[1] = cmd
                modifiedRequest[2] = 0x00
                modifiedRequest[3] = 0x03
                modifiedRequest[4] = db.size.toByte()
                System.arraycopy(db, 0, modifiedRequest, 5, db.size)
                modifiedRequest[5 + db.size] = (port shr 8).toByte()
                modifiedRequest[6 + db.size] = (port and 0xFF).toByte()
            } else {
                val ipStr = finalTargetIp ?: return
                val ipBytes = InetAddress.getByName(ipStr).address
                modifiedRequest = ByteArray(6 + ipBytes.size)
                modifiedRequest[0] = 0x05
                modifiedRequest[1] = cmd
                modifiedRequest[2] = 0x00
                modifiedRequest[3] = if (ipBytes.size == 4) 0x01.toByte() else 0x04.toByte()
                System.arraycopy(ipBytes, 0, modifiedRequest, 4, ipBytes.size)
                modifiedRequest[4 + ipBytes.size] = (port shr 8).toByte()
                modifiedRequest[5 + ipBytes.size] = (port and 0xFF).toByte()
            }
            targetOut.write(modifiedRequest)
            targetOut.flush()

            val targetReplyHeader = ByteArray(4)
            if (readExact(targetIn, targetReplyHeader) < 4) return

            val bndAddr: ByteArray = when (targetReplyHeader[3]) {
                0x01.toByte() -> {
                    val b = ByteArray(6)
                    if (readExact(targetIn, b) < 6) return
                    b
                }
                0x04.toByte() -> {
                    val b = ByteArray(18)
                    if (readExact(targetIn, b) < 18) return
                    b
                }
                0x03.toByte() -> {
                    val len = targetIn.read()
                    if (len <= 0) return
                    val b = ByteArray(len + 2)
                    if (readExact(targetIn, b) < b.size) return
                    val full = ByteArray(1 + b.size)
                    full[0] = len.toByte()
                    System.arraycopy(b, 0, full, 1, b.size)
                    full
                }
                else -> ByteArray(0)
            }

            if (targetReplyHeader[1] == 0x00.toByte() && cmd == 0x03.toByte()) {
                relayUdpAssociate(clientSocket, clientIn, clientOut, targetSocket, targetIn, upstreamHost, targetReplyHeader[3], bndAddr)
                return
            }

            if (targetReplyHeader[1] == 0x00.toByte()) {
                if (!fakeSuccessSent) {
                    clientOut.write(targetReplyHeader)
                    clientOut.write(bndAddr)
                    clientOut.flush()
                }

                if (peekedData != null) {
                    targetOut.write(peekedData)
                    targetOut.flush()
                }

                val t1 = Thread { pipe(targetIn, clientOut) { runCatching { clientSocket.shutdownOutput() } } }.apply { isDaemon = true; start() }
                val t2 = Thread { pipe(clientIn, targetOut) { runCatching { targetSocket.shutdownOutput() } } }.apply { isDaemon = true; start() }
                t1.join()
                t2.join()
            } else {
                LogRepository.w("[SockProxy] Upstream CONNECT rejected code=0x%02X target=${finalTargetDomain ?: finalTargetIp}:$port".format(targetReplyHeader[1].toInt() and 0xFF))
                if (!fakeSuccessSent) {
                    clientOut.write(targetReplyHeader)
                    clientOut.write(bndAddr)
                    clientOut.flush()
                }
            }
        } catch (e: Exception) {
            LogRepository.w("[SockProxy] Relay failed: ${e.localizedMessage}")
        } catch (t: Throwable) {
            runCatching {
                LogRepository.e("[SockProxy] Relay crashed: ${t.javaClass.simpleName}: ${t.message}")
            }
        } finally {
            if (targetSocket != null) {
                activeSockets.remove(targetSocket)
                runCatching { targetSocket.close() }
            }
            activeSockets.remove(clientSocket)
            runCatching { clientSocket.close() }
        }
    }

    private fun relayUdpAssociate(
        clientCtrl: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        targetCtrl: Socket,
        targetIn: InputStream,
        upstreamHost: String,
        bndAtyp: Byte,
        bndAddr: ByteArray
    ) {
        val (upRelayHost, upRelayPort) = parseBoundAddress(upstreamHost, bndAtyp, bndAddr)
        if (upRelayPort !in 1..65535) {
            clientOut.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            clientOut.flush()
            return
        }
        val localBindAddr = clientCtrl.localAddress ?: InetAddress.getByName("127.0.0.1")
        val clientUdp = DatagramSocket(0, localBindAddr)
        val upstreamUdp = DatagramSocket()
        activeUdpSockets.add(clientUdp)
        activeUdpSockets.add(upstreamUdp)
        if (!isLoopbackAddress(upRelayHost)) {
            runCatching { currentVpnService?.protect(upstreamUdp) }
        }
        try {
            val localIpBytes = localBindAddr.address
            val localUdpPort = clientUdp.localPort
            val rep = ByteArray(6 + localIpBytes.size)
            rep[0] = 0x05
            rep[1] = 0x00
            rep[2] = 0x00
            rep[3] = if (localIpBytes.size == 16) 0x04 else 0x01
            System.arraycopy(localIpBytes, 0, rep, 4, localIpBytes.size)
            rep[4 + localIpBytes.size] = (localUdpPort shr 8).toByte()
            rep[5 + localIpBytes.size] = (localUdpPort and 0xFF).toByte()
            clientOut.write(rep)
            clientOut.flush()

            val upstreamAddr = InetSocketAddress(InetAddress.getByName(upRelayHost), upRelayPort)
            val clientUdpEndpoint = AtomicReference<InetSocketAddress?>(null)
            val expectedClientIp = clientCtrl.inetAddress

            val cToU = Thread({
                val buf = ByteArray(65535)
                while (isRunning.get() && !clientUdp.isClosed && !upstreamUdp.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        clientUdp.receive(pkt)
                        if (expectedClientIp != null && pkt.address != expectedClientIp) continue
                        clientUdpEndpoint.set(InetSocketAddress(pkt.address, pkt.port))
                        upstreamUdp.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, upstreamAddr))
                    } catch (_: Exception) {
                        break
                    } catch (t: Throwable) {
                        runCatching {
                            LogRepository.e("[SockProxy] UDP up thread failed: ${t.javaClass.simpleName}: ${t.message}")
                        }
                        break
                    }
                }
            }, "SockProxy-UdpUp").apply { isDaemon = true; start() }

            val uToC = Thread({
                val buf = ByteArray(65535)
                while (isRunning.get() && !clientUdp.isClosed && !upstreamUdp.isClosed) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        upstreamUdp.receive(pkt)
                        val dest = clientUdpEndpoint.get() ?: continue
                        clientUdp.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, dest))
                    } catch (_: Exception) {
                        break
                    } catch (t: Throwable) {
                        runCatching {
                            LogRepository.e("[SockProxy] UDP down thread failed: ${t.javaClass.simpleName}: ${t.message}")
                        }
                        break
                    }
                }
            }, "SockProxy-UdpDown").apply { isDaemon = true; start() }

            // Keep UDP association alive while either TCP control connection remains open
            val tWatch = Thread({
                val b = ByteArray(64)
                runCatching { while (targetIn.read(b) >= 0) {} }
                runCatching { clientCtrl.close() }
            }, "SockProxy-UdpCtrlWatch").apply { isDaemon = true; start() }

            val b = ByteArray(64)
            runCatching { while (clientIn.read(b) >= 0) {} }
            runCatching { targetCtrl.close() }
            runCatching { clientUdp.close() }
            runCatching { upstreamUdp.close() }
            cToU.join(1000)
            uToC.join(1000)
            tWatch.join(500)
        } finally {
            activeUdpSockets.remove(clientUdp)
            activeUdpSockets.remove(upstreamUdp)
            runCatching { clientUdp.close() }
            runCatching { upstreamUdp.close() }
        }
    }

    private fun parseBoundAddress(fallbackHost: String, atyp: Byte, bnd: ByteArray): Pair<String, Int> {
        return when (atyp) {
            0x01.toByte() -> if (bnd.size >= 6) {
                val ip = InetAddress.getByAddress(bnd.copyOfRange(0, 4)).hostAddress ?: fallbackHost
                val effIp = if (ip == "0.0.0.0") fallbackHost else ip
                val port = ((bnd[4].toInt() and 0xFF) shl 8) or (bnd[5].toInt() and 0xFF)
                effIp to port
            } else fallbackHost to 0
            0x04.toByte() -> if (bnd.size >= 18) {
                val ip = InetAddress.getByAddress(bnd.copyOfRange(0, 16)).hostAddress ?: fallbackHost
                val effIp = if (ip == "::" || ip == "0:0:0:0:0:0:0:0") fallbackHost else ip
                val port = ((bnd[16].toInt() and 0xFF) shl 8) or (bnd[17].toInt() and 0xFF)
                effIp to port
            } else fallbackHost to 0
            else -> fallbackHost to 0
        }
    }

    private fun readExact(ins: InputStream, b: ByteArray): Int {
        var o = 0
        while (o < b.size) {
            val c = ins.read(b, o, b.size - o)
            if (c < 0) return o
            o += c
        }
        return o
    }

    private fun pipe(ins: InputStream, out: OutputStream, onEof: () -> Unit) {
        try {
            val buffer = ByteArray(32768)
            while (isRunning.get()) {
                val n = ins.read(buffer)
                if (n <= 0) break
                out.write(buffer, 0, n)
                out.flush()
            }
        } catch (_: Exception) {
        } catch (t: Throwable) {
            runCatching {
                LogRepository.e("[SockProxy] Pipe failed: ${t.javaClass.simpleName}: ${t.message}")
            }
        } finally {
            runCatching { onEof() }
        }
    }

    fun stop() {
        if (!isRunning.getAndSet(false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        synchronized(activeSockets) {
            activeSockets.forEach { runCatching { it.close() } }
            activeSockets.clear()
        }
        synchronized(activeUdpSockets) {
            activeUdpSockets.forEach { runCatching { it.close() } }
            activeUdpSockets.clear()
        }
        mainThread?.interrupt()
        mainThread = null
        runCatching { executor.shutdownNow() }
    }

    companion object {
        fun isLoopbackAddress(host: String): Boolean {
            val clean = host.trim().trim('[', ']')
            return clean == "127.0.0.1" || clean.equals("localhost", ignoreCase = true) || clean == "::1"
        }

        /**
         * Ensures Android hotspot proxy sharing accepts connections from local loopback and
         * RFC1918 / link-local / CGNAT hotspot client subnets (`192.168.0.0/16`, `172.16.0.0/12`,
         * `10.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`) while
         * rejecting public WAN addresses.
         */
        fun isAllowedHotspotClientAddress(addr: InetAddress?): Boolean {
            if (addr == null) return false
            if (addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress) return true
            val raw = addr.address
            if (raw.size == 4) {
                val b0 = raw[0].toInt() and 0xFF
                val b1 = raw[1].toInt() and 0xFF
                // 100.64.0.0/10 CGNAT / tether range
                if (b0 == 100 && (b1 in 64..127)) return true
                return false
            }
            if (raw.size == 16) {
                val b0 = raw[0].toInt() and 0xFF
                // Unique Local IPv6 (fc00::/7)
                if ((b0 and 0xFE) == 0xFC) return true
                return false
            }
            return false
        }
    }
}
