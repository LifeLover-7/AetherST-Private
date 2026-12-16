package io.github.immaghzbad.aetherst.shared.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit
import io.github.immaghzbad.aetherst.shared.core.NetworkClient
import io.github.immaghzbad.aetherst.shared.net.Socks5RemoteDnsClient
import okhttp3.OkHttpClient
import okhttp3.Request

object PingRepository {
    private val _pingState = MutableStateFlow(PingState())
    val pingState: StateFlow<PingState> = _pingState.asStateFlow()

    private val mutex = kotlinx.coroutines.sync.Mutex()

    private const val TCP_TIMEOUT_MS = 7000
    private const val HTTP_TIMEOUT_MS = 9000

    @Volatile private var cachedClientKey: String? = null
    @Volatile private var cachedClient: OkHttpClient? = null
    private val clientLock = Any()

    private fun getOrCreateClient(socksHost: String, socksPort: Int, useProxy: Boolean): OkHttpClient {
        val key = "$useProxy|$socksHost:$socksPort"
        synchronized(clientLock) {
            cachedClient?.let { existing ->
                if (cachedClientKey == key) return existing
                runCatching { existing.connectionPool.evictAll() }
                runCatching { existing.dispatcher.executorService.shutdown() }
            }
            val created = if (useProxy) {
                Socks5RemoteDnsClient.buildClient(
                    base = NetworkClient.instance,
                    socksHost = socksHost,
                    socksPort = socksPort,
                    timeoutMs = HTTP_TIMEOUT_MS.toLong(),
                    followRedirects = false,
                    retryOnConnectionFailure = false
                )
            } else {
                NetworkClient.instance.newBuilder()
                    .proxy(Proxy.NO_PROXY)
                    .connectTimeout(HTTP_TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
                    .readTimeout(HTTP_TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
                    .writeTimeout(HTTP_TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
                    .retryOnConnectionFailure(false)
                    .followRedirects(false)
                    .followSslRedirects(false)
                    .build()
            }
            cachedClient = created
            cachedClientKey = key
            return created
        }
    }

    private fun evictPooledConnections() {
        synchronized(clientLock) {
            runCatching { cachedClient?.connectionPool?.evictAll() }
        }
    }

    suspend fun runPing(
        socksHost: String,
        socksPort: Int,
        useProxy: Boolean,
        pingUrl: String
    ) {
        if (!mutex.tryLock()) return
        try {
            _pingState.value = _pingState.value.copy(isPinging = true, error = null)
            val result = withContext(Dispatchers.IO) {
                val primaryUrl = pingUrl.trim().ifEmpty { "https://www.gstatic.com/generate_204" }
                // IP-literal targets first: they skip the exit's remote DNS resolver entirely, which
                // is the usual reason a perfectly healthy tunnel (WireGuard exit, Android hotspot,
                // Firefox MASQUE) reports "no result" for a domain-based ping. The custom/user URL
                // is still honoured as the preferred HTTP probe target.
                val candidateUrls = listOf(
                    "https://1.1.1.1/",
                    primaryUrl,
                    "https://cp.cloudflare.com/generate_204",
                    "https://www.gstatic.com/generate_204"
                ).distinct()
                val resolvedHost = socksHost.trim().ifEmpty { "127.0.0.1" }
                val resolvedPort = if (socksPort in 1..65535) socksPort else 2020
                val url = candidateUrls.first()
                val target = parseTarget(url)
                var tcpMs = -1L
                var tcpErr: String? = null
                for (candidate in candidateUrls) {
                    val t = parseTarget(candidate)
                    val (ms, err) = measureTcpConnect(t.host, t.port, resolvedHost, resolvedPort, useProxy)
                    if (ms >= 0) {
                        tcpMs = ms; tcpErr = null; break
                    }
                    if (tcpErr == null) tcpErr = err
                }
                if (tcpMs < 0) {
                    evictPooledConnections()
                    return@withContext Triple(-1L, -1L, tcpErr ?: "TCP failed")
                }
                val (httpMs, httpErr) = measureHttpWarm(url, resolvedHost, resolvedPort, useProxy)
                if (httpMs < 0) {
                    evictPooledConnections()
                    // A SOCKS5 CONNECT that completed means the proxy chain really carried
                    // the TCP flow to the destination. Blocked/refused HTTPS targets (common
                    // in hotspot mode and on exits that only allow 80/443) must not turn a
                    // healthy tunnel into a "TIMEOUT" ping.
                    LogRepository.w("HTTPS probe failed (${httpErr ?: "unknown"}); reporting SOCKS5 TCP connect latency ${tcpMs}ms", "Ping")
                    return@withContext Triple(tcpMs, -1L, null)
                }
                // Report proxy TCP-connect latency as the ping metric. The HTTPS request
                // remains a separate reachability check; TLS/HTTP server time must not be
                // mislabeled as network latency.
                Triple(tcpMs, httpMs, null)
            }
            if (result.first >= 0) {
                _pingState.value = PingState(ms = result.first, isPinging = false)
                LogRepository.i("Ping: ${result.first}ms TCP connect (HTTPS probe=${result.second}ms) via $pingUrl", "Ping")
            } else {
                val reason = result.third ?: "Timeout"
                _pingState.value = PingState(ms = -1, isPinging = false, error = reason)
                if (result.second >= 0) {
                    LogRepository.w("TCP connect completed in ${result.second}ms but HTTPS probe failed: $reason", "Ping")
                } else {
                    LogRepository.w("Ping failed: $reason", "Ping")
                }
            }
        } finally {
            mutex.unlock()
        }
    }

    private fun parseTarget(url: String): Target {
        return try {
            val uri = java.net.URI(url)
            val host = uri.host ?: "www.gstatic.com"
            val port = when {
                uri.port != -1 -> uri.port
                uri.scheme == "https" -> 443
                else -> 80
            }
            Target(host, port)
        } catch (_: Exception) {
            Target("www.gstatic.com", 443)
        }
    }

    private fun measureTcpConnect(
        host: String,
        port: Int,
        socksHost: String,
        socksPort: Int,
        useProxy: Boolean
    ): Pair<Long, String?> {
        return try {
            Socket().use { socket ->
                socket.soTimeout = TCP_TIMEOUT_MS
                val startedAt = System.nanoTime()
                val connectHost = if (useProxy) socksHost else host
                val connectPort = if (useProxy) socksPort else port
                socket.connect(
                    InetSocketAddress(connectHost, connectPort),
                    TCP_TIMEOUT_MS
                )

                if (useProxy) {
                    // Use an explicit SOCKS5 CONNECT exchange instead of the JVM's
                    // SOCKS Socket implementation. This keeps remote DNS at the proxy
                    // and measures the complete proxy-to-destination connection RTT.
                    val input = socket.getInputStream()
                    val output = socket.getOutputStream()
                    output.write(byteArrayOf(0x05, 0x01, 0x00))
                    output.flush()
                    val greeting = readExact(input, 2)
                    if (greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) {
                        throw java.io.IOException("SOCKS5 no-auth negotiation rejected")
                    }

                    val request = buildSocks5ConnectRequest(host, port)
                    output.write(request)
                    output.flush()

                    val reply = readExact(input, 4)
                    if (reply[0] != 0x05.toByte()) {
                        throw java.io.IOException("Invalid SOCKS5 CONNECT response")
                    }
                    val replyCode = reply[1].toInt() and 0xFF
                    if (replyCode != 0) {
                        throw java.io.IOException("SOCKS5 CONNECT rejected (code=$replyCode)")
                    }
                    when (reply[3].toInt() and 0xFF) {
                        0x01 -> readExact(input, 6)
                        0x03 -> {
                            val length = readExact(input, 1)[0].toInt() and 0xFF
                            readExact(input, length + 2)
                        }
                        0x04 -> readExact(input, 18)
                        else -> throw java.io.IOException("Invalid SOCKS5 bound-address type")
                    }
                }

                ((System.nanoTime() - startedAt) / 1_000_000L) to null
            }
        } catch (e: Exception) {
            -1L to classifyPingFailure("TCP", e)
        }
    }

    /**
     * Builds a SOCKS5 CONNECT request. IP literals are encoded with ATYP 1/4 so the proxy never
     * has to perform a DNS lookup for the ping target (WG exits and hotspot upstreams frequently
     * fail or time out on remote DNS while their TCP data plane is fine).
     */
    internal fun buildSocks5ConnectRequest(host: String, port: Int): ByteArray {
        val trimmed = host.trim().removeSurrounding("[", "]")
        val v4 = parseIpv4(trimmed)
        val out = java.io.ByteArrayOutputStream(64)
        out.write(0x05)
        out.write(0x01)
        out.write(0x00)
        when {
            v4 != null -> {
                out.write(0x01)
                out.write(v4)
            }
            trimmed.contains(':') && runCatching { java.net.InetAddress.getByName(trimmed).address.size == 16 }.getOrDefault(false) -> {
                out.write(0x04)
                out.write(java.net.InetAddress.getByName(trimmed).address)
            }
            else -> {
                val hostBytes = java.net.IDN.toASCII(trimmed).toByteArray(Charsets.US_ASCII)
                require(hostBytes.isNotEmpty() && hostBytes.size <= 255) { "Invalid ping target hostname" }
                out.write(0x03)
                out.write(hostBytes.size)
                out.write(hostBytes)
            }
        }
        out.write((port ushr 8) and 0xFF)
        out.write(port and 0xFF)
        return out.toByteArray()
    }

    private fun parseIpv4(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || part.any { !it.isDigit() }) return null
            val value = part.toIntOrNull() ?: return null
            if (value !in 0..255) return null
            if (part.length > 1 && part[0] == '0') return null
            bytes[i] = value.toByte()
        }
        return bytes
    }

    private fun readExact(input: java.io.InputStream, size: Int): ByteArray {
        val bytes = ByteArray(size)
        var offset = 0
        while (offset < size) {
            val count = input.read(bytes, offset, size - offset)
            if (count < 0) throw java.io.EOFException("SOCKS5 response ended early")
            offset += count
        }
        return bytes
    }

    private fun measureHttpWarm(
        urlString: String,
        socksHost: String,
        socksPort: Int,
        useProxy: Boolean
    ): Pair<Long, String?> {
        val client = getOrCreateClient(socksHost, socksPort, useProxy)
        return try {
            val req = Request.Builder().url(urlString).get().header("Connection", "keep-alive").build()
            val start = System.nanoTime()
            val code = client.newCall(req).execute().use { resp ->
                resp.body?.close()
                resp.code
            }
            val elapsed = (System.nanoTime() - start) / 1_000_000
            if (code == 204 || code == 200) elapsed to null else -1L to "HTTP $code"
        } catch (e: Exception) {
            -1L to classifyPingFailure("HTTP", e)
        }
    }

    private fun classifyPingFailure(stage: String, e: Exception): String {
        val msg = e.message.orEmpty().lowercase()
        Regex("""code=(\d+)""").find(msg)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let { code ->
            return "Exit refused (SOCKS5 rep=$code)"
        }
        return when {
            e is java.net.SocketTimeoutException || msg.contains("timed out") -> "$stage Timeout"
            msg.contains("connection refused") || msg.contains("econnrefused") -> "Proxy Refused"
            msg.contains("socks") -> "SOCKS5 Error"
            e is javax.net.ssl.SSLException || msg.contains("ssl") || msg.contains("tls") -> "TLS Error"
            msg.contains("unknownhost") -> "DNS Error"
            else -> "$stage Error (${e.javaClass.simpleName})"
        }
    }

    fun reset() {
        evictPooledConnections()
        _pingState.value = PingState()
    }

    private data class Target(val host: String, val port: Int)
}
