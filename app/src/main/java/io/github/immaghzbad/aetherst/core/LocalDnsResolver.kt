package io.github.immaghzbad.aetherst.core

import android.net.VpnService
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.net.DnsQueryCache
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.concurrent.atomic.AtomicBoolean

class LocalDnsResolver(
    private val vpnService: VpnService,
    socksHost: String,
    socksPort: Int,
    private val useDoh: Boolean = false,
    private val socksReadTimeoutMs: Int = 4_000
) {
    @Volatile private var upstreamTarget: Pair<String, Int> = socksHost to socksPort
    private val dnsCache = DnsQueryCache()
    private val closed = AtomicBoolean(false)

    /**
     * Battery: one persistent DNS-over-TCP connection to the local SOCKS listener instead of a
     * fresh TCP + SOCKS5 greeting + CONNECT per query. The log showed 1500+ cache misses, each
     * opening a new `socks-wg-exit-in` flow. DNS/TCP (RFC 1035/7766) multiplexes queries on one
     * connection; access is serialized by [tcpLock], and a stale/closed connection is replaced
     * once on the next query.
     */
    private data class TcpDnsConnection(
        val key: String,
        val socket: Socket,
        val input: InputStream,
        val output: OutputStream
    )
    private val tcpLock = Any()
    @Volatile private var tcpConn: TcpDnsConnection? = null

    fun updateUpstream(host: String, port: Int) {
        val next = host to port
        val prev = upstreamTarget
        upstreamTarget = next
        // Any loopback listener rebind invalidates the persistent DNS/TCP socket; close the
        // old one immediately (its port belongs to the previous exit/tunnel generation).
        if (prev != next) {
            closeTcpConnection()
        }
        // Preserve cached positive DNS answers across local loopback port rebinds so
        // layer-2 session recovery does not reset dnsHit to 0 or cause DNS retry storms.
        if (prev.first != next.first) {
            dnsCache.clear()
        }
    }

    private fun closeTcpConnection() {
        // Closing the socket outside the lock also unblocks a reader waiting on a stale flow.
        runCatching { tcpConn?.socket?.close() }
        synchronized(tcpLock) {
            runCatching { tcpConn?.socket?.close() }
            tcpConn = null
        }
    }

    fun cacheHits(): Long = dnsCache.cacheHits.get()
    fun cacheMisses(): Long = dnsCache.cacheMisses.get()
    fun coalescedHits(): Long = dnsCache.coalescedHits.get()

    fun resolveFromCacheOnly(query: ByteArray): ByteArray? {
        if (closed.get() || !isUsableQuery(query)) return null
        return dnsCache.getCached(query)
    }

    /**
     * Resolves DNS strictly through the active SOCKS5 tunnel with in-memory TTL caching and
     * in-flight single-flight deduplication so bursts never saturate tunnel threads or leak
     * plaintext queries directly onto the physical network.
     */
    fun resolve(query: ByteArray, serverIp: String): ByteArray? {
        if (closed.get()) return null
        if (!isUsableQuery(query)) return null
        return dnsCache.resolveCoalesced(query) { q ->
            resolveViaSocksWithRetry(q, serverIp)
        }
    }

    fun shutdown() {
        closed.set(true)
        closeTcpConnection()
        dnsCache.clear()
    }

    private data class DohResolver(val ip: String, val host: String)

    private fun resolveViaSocksWithRetry(query: ByteArray, serverIp: String): ByteArray? {
        if (useDoh) {
            if (closed.get()) return null

            // Firefox/Fastly exits can intermittently stall one DoH provider even while
            // the CONNECT tunnel remains alive. Try independent HTTPS resolvers instead
            // of retrying the same Cloudflare endpoint forever.
            val preferred = dohResolverFor(serverIp)
            val fallback = if (preferred.ip == "1.1.1.1") {
                DohResolver("8.8.8.8", "dns.google")
            } else {
                DohResolver("1.1.1.1", "cloudflare-dns.com")
            }

            for (resolver in listOf(preferred, fallback).distinctBy { it.ip }) {
                if (closed.get()) return null
                resolveViaSocksDoh(query, resolver)?.let { return it }
            }
            return null
        }
        // Battery: a failed DNS lookup used to open up to 5 sockets (4x TCP/53 + DoH) with
        // multi-second timeouts each, blocking a tunnel thread for ~15s per query. Try the
        // requested resolver, then one alternate, then a single DoH fallback with short timeouts.
        val tcpAttemptTimeoutMs = minOf(socksReadTimeoutMs, 1_800).coerceAtLeast(1_200)
        val sticky = lastWorkingTcpServer
        val tcpCandidates = buildList {
            if (sticky != null) add(sticky)
            if (serverIp.isNotBlank()) add(serverIp.trim())
            if (sticky == null) {
                add("1.1.1.1")
                add("8.8.8.8")
            }
        }.distinct().take(2)
        for (candidate in tcpCandidates) {
            if (closed.get()) return null
            val resolved = resolveViaSocksTcp(query, candidate, readTimeoutOverrideMs = tcpAttemptTimeoutMs)
            if (resolved != null) {
                lastWorkingTcpServer = candidate
                return resolved
            }
            // Do not keep a dead resolver sticky, otherwise every query pays its timeout first.
            if (candidate == lastWorkingTcpServer) lastWorkingTcpServer = null
        }
        if (closed.get()) return null
        // Fall back to DoH over TCP/443 if TCP/53 stalls or is filtered upstream.
        resolveViaSocksDoh(query, DohResolver("8.8.8.8", "dns.google"))?.let { return it }
        return null
    }

    @Volatile private var lastWorkingTcpServer: String? = null
    @Volatile private var lastFailureLogAtMs: Long = 0L

    private fun logResolverFailure(message: String) {
        val now = System.currentTimeMillis()
        if (now - lastFailureLogAtMs < 5_000L) return
        lastFailureLogAtMs = now
        LogRepository.w(message)
    }

    private fun dohResolverFor(serverIp: String): DohResolver {
        return when (serverIp.trim().lowercase()) {
            "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844" ->
                DohResolver("8.8.8.8", "dns.google")
            "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9" ->
                DohResolver("9.9.9.9", "dns.quad9.net")
            "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff" ->
                DohResolver("94.140.14.14", "dns.adguard-dns.com")
            else -> DohResolver("1.1.1.1", "cloudflare-dns.com")
        }
    }

    private fun isUsableQuery(data: ByteArray): Boolean {
        if (data.size < 17) return false
        if (data[2].toInt() and 0x80 != 0) return false
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        return qdCount in 1..8
    }

    /**
     * DNS is carried as RFC 8484 DoH over a SOCKS CONNECT to TCP/443.
     * This is essential for restricted exits such as Mozilla Fastly, which reject
     * arbitrary TCP/53. The socket to the local SOCKS listener is protected from
     * Android's VpnService; the SOCKS proxy then carries TLS through the active exit.
     */
    private fun resolveViaSocksDoh(query: ByteArray, resolver: DohResolver): ByteArray? {
        if (closed.get()) return null
        val address = runCatching { InetAddress.getByName(resolver.ip) }.getOrNull() ?: return null
        val (currentHost, currentPort) = upstreamTarget
        val proxySocket = Socket()
        runCatching { vpnService.protect(proxySocket) }
        var tlsSocket: SSLSocket? = null
        return try {
            proxySocket.tcpNoDelay = true
            proxySocket.connect(InetSocketAddress(currentHost, currentPort), 5000)
            proxySocket.soTimeout = 6000
            val proxyIn = proxySocket.getInputStream()
            val proxyOut = proxySocket.getOutputStream()
            proxyOut.write(byteArrayOf(5, 1, 0))
            proxyOut.flush()
            val greeting = ByteArray(2)
            if (!readExact(proxyIn, greeting) || greeting[0] != 5.toByte() || greeting[1] != 0.toByte()) return null
            proxyOut.write(connectRequest(address, 443))
            proxyOut.flush()
            if (!readSocksReply(proxyIn)) return null

            val activeTlsSocket = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(proxySocket, resolver.host, 443, true) as SSLSocket
            tlsSocket = activeTlsSocket
            activeTlsSocket.soTimeout = 6000
            val sslParams = activeTlsSocket.sslParameters
            sslParams.endpointIdentificationAlgorithm = "HTTPS"
            runCatching { sslParams.serverNames = listOf(SNIHostName(resolver.host)) }
            activeTlsSocket.sslParameters = sslParams
            activeTlsSocket.startHandshake()

            val tlsIn = activeTlsSocket.inputStream
            val tlsOut = activeTlsSocket.outputStream
            val requestHeaders = (
                "POST /dns-query HTTP/1.1\r\n" +
                "Host: ${resolver.host}\r\n" +
                "Accept: application/dns-message\r\n" +
                "Content-Type: application/dns-message\r\n" +
                "Content-Length: ${query.size}\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
            tlsOut.write(requestHeaders)
            tlsOut.write(query)
            tlsOut.flush()

            val statusLine = readHttpLine(tlsIn) ?: return null
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: return null
            val headers = LinkedHashMap<String, String>()
            var headerBytes = statusLine.length
            while (true) {
                val line = readHttpLine(tlsIn) ?: return null
                headerBytes += line.length
                if (headerBytes > 16_384) return null
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] =
                    line.substring(colon + 1).trim()
            }
            if (statusCode != 200) {
                LogRepository.w("[DnsResolver] DoH endpoint ${resolver.host} returned HTTP $statusCode")
                return null
            }
            val body = when {
                headers["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true ->
                    readChunkedBody(tlsIn) ?: return null
                headers["content-length"]?.toIntOrNull() != null -> {
                    val length = headers["content-length"]!!.toInt()
                    if (length !in 12..65_535) return null
                    ByteArray(length).also { if (!readExact(tlsIn, it)) return null }
                }
                else -> return null
            }
            if (body.size < 12 || body[0] != query[0] || body[1] != query[1] ||
                (body[2].toInt() and 0x80) == 0
            ) return null
            body
        } catch (e: Exception) {
            logResolverFailure("[DnsResolver] SOCKS DoH failed via ${resolver.host}: ${e.localizedMessage}")
            null
        } finally {
            runCatching { tlsSocket?.close() }
            runCatching { proxySocket.close() }
        }
    }


    private fun resolveViaSocksTcp(
        query: ByteArray,
        serverIp: String,
        readTimeoutOverrideMs: Int = socksReadTimeoutMs
    ): ByteArray? {
        if (closed.get()) return null
        val timeoutMs = readTimeoutOverrideMs.coerceIn(1_000, 15_000)
        val (currentHost, currentPort) = upstreamTarget
        val key = "$currentHost:$currentPort|${serverIp.trim()}"
        synchronized(tcpLock) {
            // First attempt uses the cached connection if present; a stale connection that
            // fails mid-query is dropped and retried exactly once on a fresh socket.
            for (attempt in 0..1) {
                if (closed.get()) return null
                val existing = tcpConn?.takeIf { it.key == key && !it.socket.isClosed && it.socket.isConnected }
                val conn = existing ?: openTcpDnsConnection(key, currentHost, currentPort, serverIp, timeoutMs)
                if (conn == null) {
                    if (attempt == 0) {
                        logResolverFailure("[DnsResolver] SOCKS DNS/TCP failed server=$serverIp: connect/handshake failed")
                    }
                    return null
                }
                tcpConn = conn
                try {
                    conn.socket.soTimeout = timeoutMs
                    conn.output.write(byteArrayOf((query.size shr 8).toByte(), (query.size and 0xFF).toByte()))
                    conn.output.write(query)
                    conn.output.flush()
                    val lenHeader = ByteArray(2)
                    if (!readExact(conn.input, lenHeader)) throw java.io.IOException("EOF reading DNS/TCP length")
                    val len = ((lenHeader[0].toInt() and 0xFF) shl 8) or (lenHeader[1].toInt() and 0xFF)
                    if (len !in 12..65_535) throw java.io.IOException("Invalid DNS/TCP response length $len")
                    val body = ByteArray(len)
                    if (!readExact(conn.input, body)) throw java.io.IOException("EOF reading DNS/TCP body")
                    if (body[0] != query[0] || body[1] != query[1] || (body[2].toInt() and 0x80) == 0) {
                        throw java.io.IOException("Malformed/out-of-order DNS/TCP response")
                    }
                    return body
                } catch (e: Exception) {
                    runCatching { conn.socket.close() }
                    if (tcpConn === conn) tcpConn = null
                    if (existing == null || attempt == 1) {
                        logResolverFailure("[DnsResolver] SOCKS DNS/TCP failed server=$serverIp: ${e.localizedMessage}")
                        return null
                    }
                    // Existing connection was closed by the exit while idle: retry once below.
                }
            }
        }
        return null
    }

    /** Opens a protected SOCKS5 CONNECT to `serverIp:53` and keeps the socket open for reuse. */
    private fun openTcpDnsConnection(
        key: String,
        proxyHost: String,
        proxyPort: Int,
        serverIp: String,
        timeoutMs: Int
    ): TcpDnsConnection? {
        val address = runCatching { InetAddress.getByName(serverIp) }.getOrNull() ?: return null
        val socket = Socket()
        runCatching { vpnService.protect(socket) }
        return try {
            socket.tcpNoDelay = true
            socket.keepAlive = true
            socket.connect(InetSocketAddress(proxyHost, proxyPort), 2500)
            socket.soTimeout = timeoutMs
            val ins = socket.getInputStream()
            val out = socket.getOutputStream()
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val greeting = ByteArray(2)
            if (!readExact(ins, greeting) || greeting[0] != 5.toByte() || greeting[1] != 0.toByte()) {
                runCatching { socket.close() }
                return null
            }
            out.write(connectRequest(address, 53))
            out.flush()
            if (!readSocksReply(ins)) {
                runCatching { socket.close() }
                return null
            }
            TcpDnsConnection(key, socket, ins, out)
        } catch (_: Exception) {
            runCatching { socket.close() }
            null
        }
    }

    private fun connectRequest(address: InetAddress, port: Int): ByteArray {
        val ip = address.address
        val req = ByteArray(6 + ip.size)
        req[0] = 5
        req[1] = 1
        req[3] = if (ip.size == 4) 1 else 4
        System.arraycopy(ip, 0, req, 4, ip.size)
        req[4 + ip.size] = ((port shr 8) and 0xFF).toByte()
        req[5 + ip.size] = (port and 0xFF).toByte()
        return req
    }

    private fun readHttpLine(input: InputStream): String? {
        val bytes = java.io.ByteArrayOutputStream()
        var previous = -1
        while (bytes.size() < 8192) {
            val next = input.read()
            if (next < 0) return null
            if (previous == 13 && next == 10) {
                val line = bytes.toByteArray()
                return String(line, 0, (line.size - 1).coerceAtLeast(0), Charsets.US_ASCII)
            }
            bytes.write(next)
            previous = next
        }
        return null
    }

    private fun readChunkedBody(input: InputStream): ByteArray? {
        val body = java.io.ByteArrayOutputStream()
        while (body.size() <= 65_535) {
            val sizeLine = readHttpLine(input) ?: return null
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
            if (size == 0) {
                while (true) {
                    val trailer = readHttpLine(input) ?: return null
                    if (trailer.isEmpty()) break
                }
                return body.toByteArray().takeIf { it.size in 12..65_535 }
            }
            if (size < 0 || body.size() + size > 65_535) return null
            val chunk = ByteArray(size)
            if (!readExact(input, chunk)) return null
            body.write(chunk)
            val crlf = ByteArray(2)
            if (!readExact(input, crlf) || crlf[0] != 13.toByte() || crlf[1] != 10.toByte()) return null
        }
        return null
    }

    /** Reads and validates the complete SOCKS5 CONNECT reply (RFC 1928). */
    private fun readSocksReply(input: InputStream): Boolean {
        val header = ByteArray(4)
        if (!readExact(input, header)) return false
        if (header[0] != 5.toByte() || header[1] != 0.toByte() || header[2] != 0.toByte()) {
            return false
        }

        val addressLength = when (header[3].toInt() and 0xFF) {
            1 -> 4 // IPv4
            3 -> {
                val length = ByteArray(1)
                if (!readExact(input, length)) return false
                length[0].toInt() and 0xFF
            }
            4 -> 16 // IPv6
            else -> return false
        }
        if (addressLength == 0 || !readExact(input, ByteArray(addressLength))) return false

        // The bound address is followed by a two-byte network-order port.
        return readExact(input, ByteArray(2))
    }

    private fun readExact(ins: InputStream, buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val n = ins.read(buffer, offset, buffer.size - offset)
            if (n <= 0) return false
            offset += n
        }
        return true
    }
}
