package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight ephemeral loopback HTTP proxy bridging in-app WebView traffic through
 * any active SOCKS5 upstream (Aether Layer-1 MASQUE/GOOL/WG/MIM, Psiphon, Tor, Firefox VPN,
 * Proton WireGuard, or Custom SOCKS5). Ensures Android WebView can access blocked login/download
 * portals even when the app UID is excluded from VpnService to avoid tunnel loops.
 */
class LocalHttpToSocks5Bridge(
    private val upstreamHost: String = "127.0.0.1",
    private val upstreamSocksPort: Int,
    private val listenHost: String = "127.0.0.1",
    private val requestedListenPort: Int = 0,
    private val upstreamPortProvider: (() -> Int)? = null,
    private val socketProtector: ((Socket) -> Unit)? = null
) : Closeable {

    private val running = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val executor = Executors.newCachedThreadPool()

    val listenPort: Int
        get() = server?.localPort ?: -1

    fun start(): Int {
        if (running.getAndSet(true)) return listenPort
        val ss = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getByName(listenHost), requestedListenPort), 128)
        }
        server = ss
        acceptThread = Thread({
            while (running.get()) {
                val client = try { ss.accept() } catch (_: Exception) { break }
                executor.execute { handleClient(client) }
            }
        }, "WebViewHttpToSocks").apply {
            isDaemon = true
            start()
        }
        return ss.localPort
    }

    private fun handleClient(client: Socket) {
        var socks: Socket? = null
        try {
            client.tcpNoDelay = true
            client.soTimeout = 30_000
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            val headerBytes = readHttpHeaders(cIn)
            if (headerBytes.isEmpty()) return

            val text = String(headerBytes, Charsets.ISO_8859_1)
            val lines = text.split("\r\n")
            val reqLineParts = lines.firstOrNull().orEmpty().split(" ")
            if (reqLineParts.size < 3) return
            val method = reqLineParts[0].uppercase(Locale.ROOT)
            val rawTarget = reqLineParts[1]
            val version = reqLineParts[2]

            val isConnect = method == "CONNECT"
            val targetHost: String
            val targetPort: Int
            var originBytes = ByteArray(0)

            if (isConnect) {
                val authority = rawTarget.substringBefore("/")
                if (authority.startsWith("[")) {
                    val end = authority.indexOf(']')
                    if (end <= 1) return
                    targetHost = authority.substring(1, end)
                    targetPort = authority.substring(end + 1).removePrefix(":").toIntOrNull() ?: 443
                } else {
                    targetHost = authority.substringBefore(":").trim()
                    targetPort = authority.substringAfter(":", "443").toIntOrNull() ?: 443
                }
            } else {
                val uri = runCatching { URI(rawTarget) }.getOrNull()
                val hostHeader = lines.firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                    ?.substringAfter(":")?.trim().orEmpty()
                targetHost = (uri?.host?.takeIf { it.isNotBlank() } ?: hostHeader.substringBefore(":")).trim()
                if (targetHost.isEmpty()) return
                targetPort = uri?.port?.takeIf { it > 0 }
                    ?: hostHeader.substringAfter(":", "").toIntOrNull()
                    ?: if (uri?.scheme.equals("https", true)) 443 else 80
                val path = uri?.rawPath?.ifEmpty { "/" } ?: rawTarget
                val fullPath = if (uri?.rawQuery != null) "$path?${uri.rawQuery}" else path
                val sb = StringBuilder()
                sb.append("$method $fullPath $version\r\n")
                var hasConnection = false
                for (i in 1 until lines.size) {
                    val l = lines[i]
                    if (l.isEmpty() || l.startsWith("Proxy-Connection", true) || l.startsWith("Proxy-Authorization", true)) continue
                    if (l.startsWith("Connection:", true)) {
                        sb.append("Connection: close\r\n")
                        hasConnection = true
                    } else {
                        sb.append(l).append("\r\n")
                    }
                }
                if (!hasConnection) sb.append("Connection: close\r\n")
                sb.append("\r\n")
                originBytes = sb.toString().toByteArray(Charsets.ISO_8859_1)
            }

            if (targetHost.isEmpty() || targetPort !in 1..65535) return

            val resolvedUpstreamPort = (upstreamPortProvider?.invoke() ?: upstreamSocksPort).coerceIn(1, 65535)
            socks = Socket()
            socketProtector?.invoke(socks)
            socks.tcpNoDelay = true
            socks.soTimeout = 30_000
            socks.connect(InetSocketAddress(upstreamHost, resolvedUpstreamPort), 5_000)
            val sIn = socks.getInputStream()
            val sOut = socks.getOutputStream()

            sOut.write(byteArrayOf(0x05, 0x01, 0x00))
            sOut.flush()
            val greet = ByteArray(2)
            if (readExact(sIn, greet) < 2 || greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
                cOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                cOut.flush()
                return
            }

            val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
            if (hostBytes.size > 255) return
            val req = ByteArray(7 + hostBytes.size)
            req[0] = 0x05
            req[1] = 0x01
            req[2] = 0x00
            req[3] = 0x03
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
            sOut.write(req)
            sOut.flush()

            val rep = ByteArray(4)
            if (readExact(sIn, rep) < 4) return
            when (rep[3]) {
                0x01.toByte() -> readExact(sIn, ByteArray(6))
                0x04.toByte() -> readExact(sIn, ByteArray(18))
                0x03.toByte() -> {
                    val len = sIn.read()
                    if (len >= 0) readExact(sIn, ByteArray(len + 2))
                }
            }
            if (rep[1] != 0x00.toByte()) {
                cOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                cOut.flush()
                return
            }

            socks.soTimeout = 180_000
            client.soTimeout = 180_000
            if (isConnect) {
                cOut.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                cOut.flush()
                val tDown = Thread { pipe(sIn, cOut) { runCatching { client.shutdownOutput() } } }.apply { isDaemon = true; start() }
                val tUp = Thread { pipe(cIn, sOut) { runCatching { socks.shutdownOutput() } } }.apply { isDaemon = true; start() }
                tDown.join()
                tUp.join()
            } else {
                sOut.write(originBytes)
                sOut.flush()
                val tUp = Thread { pipe(cIn, sOut) { runCatching { socks.shutdownOutput() } } }.apply { isDaemon = true; start() }
                pipe(sIn, cOut) { runCatching { client.shutdownOutput() } }
                runCatching { socks.close() }
                tUp.join(3_000)
            }
        } catch (_: Exception) {
        } finally {
            runCatching { socks?.close() }
            runCatching { client.close() }
        }
    }

    override fun close() {
        if (!running.getAndSet(false)) return
        runCatching { server?.close() }
        server = null
        runCatching { acceptThread?.interrupt() }
        acceptThread = null
        runCatching { executor.shutdownNow() }
    }

    private fun readHttpHeaders(ins: InputStream): ByteArray {
        val baos = ByteArrayOutputStream()
        var prev = -1
        var crlfCount = 0
        var total = 0
        while (total < 16384) {
            val b = ins.read()
            if (b < 0) break
            baos.write(b)
            total++
            if (prev == 13 && b == 10) {
                crlfCount++
                if (crlfCount == 2) break
            } else if (b != 10 && b != 13) {
                crlfCount = 0
            }
            prev = b
        }
        return baos.toByteArray()
    }

    private fun readExact(ins: InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val n = ins.read(buf, off, buf.size - off)
            if (n < 0) return off
            off += n
        }
        return off
    }

    private fun pipe(ins: InputStream, out: OutputStream, onEof: () -> Unit) {
        try {
            val buf = ByteArray(32768)
            while (running.get()) {
                val n = ins.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Exception) {
        } finally {
            onEof()
        }
    }

    companion object {
        fun resolveActiveUpstreamSocksPort(config: io.github.immaghzbad.aetherst.shared.model.AetherConfig): Int {
            return when (config.exitNodeMode) {
                ExitNodeMode.FIREFOX_VPN -> ActiveProxyProvider.firefoxVpnPort ?: config.firefoxVpnPort
                ExitNodeMode.CUSTOM_WG -> ActiveProxyProvider.customWgPort ?: 10805
                ExitNodeMode.CUSTOM_SOCKS5 -> ActiveProxyProvider.customSocks5Port ?: 10806
                ExitNodeMode.CUSTOM_PROXY -> ActiveProxyProvider.customProxyPort ?: 10807
                ExitNodeMode.PSIPHON_POOL -> {
                    parseUrlPort(ActiveProxyProvider.psiphonProxyUrl)
                        ?: config.psiphonSocksPort.toIntOrNull()
                        ?: 3080
                }
                ExitNodeMode.DIRECT -> {
                    parseUrlPort(ActiveProxyProvider.psiphonProxyUrl)
                        ?: parseUrlPort(ActiveProxyProvider.torProxyUrl)
                        ?: ActiveProxyProvider.layer1SocksPort
                        ?: config.socksPort.toIntOrNull()
                        ?: 2020
                }
            }.coerceIn(1, 65535)
        }

        /**
         * Resolves a control-plane SOCKS5 proxy port for account login, server-list fetch, and WebView portals.
         * Prefers the active local unified/exit SOCKS5 listener when running; falls back to primary Layer-1 port
         * when a secondary exit node is unauthenticated or not yet started.
         */
        fun resolveControlPlaneSocksPort(
            config: io.github.immaghzbad.aetherst.shared.model.AetherConfig,
            isDesktopPlatform: Boolean = io.github.immaghzbad.aetherst.platform.isDesktop
        ): Int {
            val primaryPort = config.socksPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 2020
            if (isDesktopPlatform) {
                // Desktop control-plane clients (Firefox account exchange, server lists)
                // use the stable public local proxy port. Layer-1's internal SOCKS port
                // is an upstream implementation detail and must not replace this port.
                return primaryPort
            }
            val fallbackLayer1Port = ActiveProxyProvider.layer1SocksPort?.takeIf { it in 1..65535 } ?: primaryPort
            return when (config.exitNodeMode) {
                ExitNodeMode.FIREFOX_VPN -> ActiveProxyProvider.firefoxVpnPort ?: fallbackLayer1Port
                ExitNodeMode.CUSTOM_WG -> ActiveProxyProvider.customWgPort ?: fallbackLayer1Port
                ExitNodeMode.CUSTOM_SOCKS5 -> ActiveProxyProvider.customSocks5Port ?: 10806
                ExitNodeMode.CUSTOM_PROXY -> ActiveProxyProvider.customProxyPort ?: 10807
                ExitNodeMode.PSIPHON_POOL -> parseUrlPort(ActiveProxyProvider.psiphonProxyUrl) ?: fallbackLayer1Port
                ExitNodeMode.DIRECT -> {
                    parseUrlPort(ActiveProxyProvider.psiphonProxyUrl)
                        ?: parseUrlPort(ActiveProxyProvider.torProxyUrl)
                        ?: fallbackLayer1Port
                }
            }.coerceIn(1, 65535)
        }

        private fun parseUrlPort(url: String?): Int? {
            val clean = url?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val body = clean.substringAfter("://")
            val portStr = body.substringAfter(":", "").substringBefore("/").trim()
            return portStr.toIntOrNull()?.takeIf { it in 1..65535 }
        }
    }
}
