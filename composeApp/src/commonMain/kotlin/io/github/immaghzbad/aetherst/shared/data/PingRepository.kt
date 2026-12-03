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

    private const val TCP_TIMEOUT_MS = 4000
    private const val HTTP_TIMEOUT_MS = 7000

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
                val url = pingUrl.trim().ifEmpty { "https://www.gstatic.com/generate_204" }
                val resolvedHost = socksHost.trim().ifEmpty { "127.0.0.1" }
                val resolvedPort = if (socksPort in 1..65535) socksPort else 2020
                val target = parseTarget(url)
                val (tcpMs, tcpErr) = measureTcpConnect(target.host, target.port, resolvedHost, resolvedPort, useProxy)
                if (tcpMs < 0) {
                    evictPooledConnections()
                    return@withContext Triple(-1L, -1L, tcpErr ?: "TCP failed")
                }
                val (httpMs, httpErr) = measureHttpWarm(url, resolvedHost, resolvedPort, useProxy)
                if (httpMs < 0) {
                    evictPooledConnections()
                    return@withContext Triple(-1L, tcpMs, httpErr ?: "HTTPS probe failed")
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
            val proxy = if (useProxy) Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)) else Proxy.NO_PROXY
            val socket = if (useProxy) Socket(proxy) else Socket()
            socket.use { s ->
                s.soTimeout = TCP_TIMEOUT_MS
                val start = System.nanoTime()
                s.connect(InetSocketAddress.createUnresolved(host, port), TCP_TIMEOUT_MS)
                ((System.nanoTime() - start) / 1_000_000) to null
            }
        } catch (e: Exception) {
            -1L to classifyPingFailure("TCP", e)
        }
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
