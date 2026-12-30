package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * Fastly MASQUE edges use Bearer proxy-pass authentication for both HTTP/2 and
 * the HTTP/1.1 fallback. Keep legacy edge preference for non-MASQUE servers.
 */
internal fun firefoxHttp1ConnectAuthSchemes(
    edgeHost: String,
    edgePort: Int,
    preferredAuthScheme: String
): List<String> {
    val isFastlyMasque = edgeHost.contains("fastly-masque.net", ignoreCase = true) || edgePort == 2499
    return if (isFastlyMasque) {
        listOf("Bearer")
    } else if (preferredAuthScheme == "ProxyPass") {
        listOf("ProxyPass", "Bearer")
    } else {
        listOf("Bearer", "ProxyPass")
    }
}

/**
 * Exception thrown when Firefox Accounts requires a 6-digit email verification code
 * on a newly created sessionToken before issuing OAuth tokens.
 */
class FxaVerificationRequiredException(
    val sessionTokenHex: String,
    override val message: String
) : IllegalStateException(message)

/**
 * Server-reported Firefox IP Protection account allowance. A null field means
 * Guardian did not provide that value; callers must never render it as zero.
 */
data class FirefoxAccountUsage(
    val quotaLimitBytes: Long?,
    val quotaRemainingBytes: Long?,
    val quotaResetAt: String?,
    val subscribed: Boolean?,
    val maxBytes: Long?,
    val limitedBandwidth: Boolean?,
    val quotaExhausted: Boolean,
    val fetchedAtEpochMs: Long
)

/**
 * Two-stage chained tunnel: Aether (Stage 1 anti-censorship) -> Firefox VPN / Mozilla Fastly (Stage 2 exit node).
 *
 * Implements the verified Mozilla Firefox VPN / FoxyVPN / Kumiho protocol specification:
 *  1. Control Plane:
 *     - FxA Hawk-signed requests with mandatory `hash="<payloadHash>"` (`hawk.1.payload\napplication/json\n<body>\n`).
 *     - PKCE Authorization Code Grant (`POST /v1/oauth/authorization` -> `POST /v1/token` / `/v1/oauth/token`)
 *       across both `https://oauth.accounts.firefox.com/v1` (sibling host not blocked by Fastly 406) and
 *       `https://api.accounts.firefox.com/v1`, with direct Hawk `POST /v1/oauth/token` fallback.
 *     - Guardian ProxyPass minting via `GET https://vpn.mozilla.org/api/v1/fpn/token` with mandatory
 *       `User-Agent: MozillaVPN/2.35.0 (sys:linux; iap:true)` and automatic entitlement activation
 *       via `POST https://vpn.mozilla.org/api/v1/fpn/activate` on HTTP 401/403.
 *     - Live Server List discovery from Mozilla Remote Settings:
 *       `GET https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records`
 *       extracting `protocols` -> `connect` (`host:port`), skipping `quarantined == true`, with official
 *       Fastly MASQUE/CONNECT aggregate fallbacks (`<cc>.m1.fastly-masque.net:443`).
 *  2. Data Plane:
 *     - Native Kotlin HTTP/2 (`ALPN h2`) multiplexed `CONNECT` client + HTTP/1.1 `CONNECT` fallback
 *       tunneled over Aether's Layer-1 SOCKS5 proxy (`primarySocksHost:primarySocksPort`).
 *     - Sends `Proxy-Authorization: ProxyPass <proxy_pass_jwt>` and `User-Agent: MozillaVPN/2.35.0 (sys:linux; iap:true)`.
 *     - Intercepts all DNS queries (both SOCKS5 TCP `:53` and SOCKS5 `UDP ASSOCIATE` `:53`) and resolves
 *       them via in-tunnel DNS-over-HTTPS (`POST https://1.1.1.1/dns-query` over an H2 CONNECT stream to `1.1.1.1:443`)
 *       because Mozilla's Fastly edge permits TCP ports 80 and 443 only.
 */
internal class FirefoxH2SessionLifecycle {
    private val retired = AtomicBoolean(false)
    fun canOpenStreams(): Boolean = !retired.get()
    fun retireOnGoAway(): Boolean = retired.compareAndSet(false, true)
}

internal fun edgeRaceSessionIsActive(
    tunnelRunning: Boolean,
    raceCancelled: Boolean,
    isWinner: Boolean,
    keepWinnerActive: Boolean
): Boolean = tunnelRunning && (!raceCancelled || (keepWinnerActive && isWinner))

/**
 * Android kills the entire app process (and the VPN service with it) when any raw [Thread]
 * terminates with an uncaught Throwable. Every thread and worker owned by the Firefox
 * tunnel funnels unexpected failures through this helper instead of letting them escape.
 */
private fun logFirefoxThreadFailure(context: String, error: Throwable) {
    runCatching {
        LogRepository.e(
            "[FirefoxVpn] $context failed with ${error.javaClass.simpleName}: ${error.message}",
            "FirefoxVpn"
        )
    }
}

/**
 * True when a ProxyPass acquisition diagnostic is caused by the local Layer-1 SOCKS path or
 * network not being ready yet (for example the first SOCKS5 CONNECT right after Layer-1 starts
 * returns rep=1 or times out), as opposed to rejected credentials or an HTTP error from Mozilla.
 */
internal fun isTransientProxyPassDiagnostic(diagnostic: String?): Boolean {
    val text = diagnostic?.trim().orEmpty()
    if (text.isEmpty()) return false
    if (Regex("""(?i)\bHTTP\s+\d{3}\b""").containsMatchIn(text)) return false
    return text.contains("network I/O failed", ignoreCase = true) ||
        text.contains("timed out", ignoreCase = true) ||
        text.contains("connection could not be established", ignoreCase = true) ||
        text.contains("DNS lookup failed", ignoreCase = true)
}

/**
 * Cheap end-to-end check that the Layer-1 SOCKS5 proxy actually relays traffic: performs the
 * SOCKS5 greeting and a CONNECT for [targetHost]:[targetPort] and returns true only when the
 * proxy answers rep=0. The socket is closed immediately after the reply (no TLS handshake).
 */
internal fun probeSocks5TunnelRelayReady(
    socksHost: String,
    socksPort: Int,
    targetHost: String,
    targetPort: Int,
    timeoutMs: Int = 2500
): Boolean = runCatching {
    java.net.Socket().use { socket ->
        socket.tcpNoDelay = true
        socket.connect(java.net.InetSocketAddress(socksHost, socksPort), timeoutMs)
        socket.soTimeout = timeoutMs
        val out = socket.getOutputStream()
        val ins = socket.getInputStream()
        out.write(byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greeting = ByteArray(2)
        var read = 0
        while (read < 2) {
            val n = ins.read(greeting, read, 2 - read)
            if (n < 0) return@use false
            read += n
        }
        if (greeting[0].toInt() != 0x05 || greeting[1].toInt() != 0x00) return@use false
        val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
        if (hostBytes.size > 255) return@use false
        val req = ByteArray(7 + hostBytes.size)
        req[0] = 0x05
        req[1] = 0x01
        req[2] = 0x00
        req[3] = 0x03
        req[4] = hostBytes.size.toByte()
        System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
        req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
        req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
        out.write(req)
        out.flush()
        val head = ByteArray(4)
        var got = 0
        while (got < 4) {
            val n = ins.read(head, got, 4 - got)
            if (n < 0) return@use false
            got += n
        }
        head[0].toInt() == 0x05 && head[1].toInt() == 0x00
    }
}.getOrDefault(false)

/**
 * Battery/CPU: every HTTP/1.1 CONNECT data stream dials its own TLS connection (Fastly
 * retires H2 on TUN bursts), so creating a fresh SSLContext + TrustManagerFactory +
 * SecureRandom per stream was one of the heaviest costs of an active session. Reusing one
 * context per edge also enables TLS session resumption (abbreviated handshakes) for later
 * streams.
 */
private object FirefoxEdgeTlsContexts {
    private val contexts = ConcurrentHashMap<String, javax.net.ssl.SSLContext>()
    val random: SecureRandom = SecureRandom()

    fun get(host: String): javax.net.ssl.SSLContext {
        contexts[host]?.let { return it }
        if (contexts.size > 32) contexts.clear()
        val ctx = javax.net.ssl.SSLContext.getInstance("TLS").apply {
            init(null, createFirefoxEdgeTrustManagers(host), random)
        }
        return contexts.putIfAbsent(host, ctx) ?: ctx
    }
}

class FirefoxVpnExitTunnel(
    private val token: String = "",
    private val country: String = "",
    private val binaryPath: String?,
    private val workingDir: String,
    private val primarySocksHost: String = "127.0.0.1",
    private val primarySocksPort: Int = 2020,
    val localListenPort: Int = 10810,
    private val keepWinningEdgeActiveAfterRace: Boolean = false,
    private val strictCountrySelection: Boolean = true
) {
    private val isRunning = AtomicBoolean(false)
    @Volatile private var socksServerSocket: ServerSocket? = null
    @Volatile private var httpServerSocket: ServerSocket? = null
    @Volatile private var udpRelaySocket: DatagramSocket? = null
    @Volatile private var activeH2Session: H2ConnectSession? = null
    @Volatile private var currentProxyPass: String = ""
    @Volatile private var rawCredentialToken: String = ""
    @Volatile private var currentEdgeHost: String = "us.m1.fastly-masque.net"
    @Volatile private var currentEdgePort: Int = 2499
    @Volatile private var h1EdgeConnectVerified: Boolean = false
    @Volatile private var lastSessionRotateAtMs: Long = 0L
    @Volatile private var renewalThread: Thread? = null
    private val passRefresher = SingleFlightProxyPassRefresher()
    @Volatile private var lastHttp1PrewarmAtMs: Long = 0L
    private val warmHttp1Pool = WarmHttp1TlsPool(maxWarm = 2, idleTtlMs = 100_000L)
    private val dohCache = DnsQueryCache()
    private val dohPoolLock = Any()
    private val dohKeepAlivePool = ConcurrentHashMap<String, ConcurrentLinkedDeque<PooledDohConn>>()
    @Volatile private var cachedEdgeCandidates: List<EdgeEndpoint> = emptyList()
    @Volatile private var activeControlClient: OkHttpClient? = null
    private val refusedUdpPortsUntilMs = ConcurrentHashMap<Int, Long>()
    private val blockedTcpPortsLogged = ConcurrentHashMap.newKeySet<Int>()
    private val udpConnectStreams = ConcurrentHashMap<String, UdpCapsuleRelay>()
    private val activeClientSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val workerLifecycleLock = Any()
    private val workerThreadCounter = AtomicInteger()
    @Volatile private var executor: ThreadPoolExecutor = createWorkerExecutor()

    @Volatile
    var verifiedExitIp: String? = null
        private set

    @Volatile
    var lastErrorMessage: String? = null
        private set

    data class EdgeEndpoint(
        val host: String,
        val port: Int,
        val countryCode: String
    )

    private class PooledDohConn(
        val sessionRef: H2ConnectSession,
        val targetIp: String,
        val stream: H2Stream,
        val adapter: H2StreamSocketAdapter,
        val tlsSocket: SSLSocket,
        val tlsIn: BufferedInputStream,
        val tlsOut: BufferedOutputStream
    ) {
        fun closeQuietly() {
            runCatching { tlsSocket.close() }
            runCatching { adapter.close() }
            runCatching { stream.close() }
        }
    }

    private fun clearDohKeepAlivePool() {
        val toClose = mutableListOf<PooledDohConn>()
        synchronized(dohPoolLock) {
            for (q in dohKeepAlivePool.values) {
                while (true) {
                    val item = q.pollFirst() ?: break
                    toClose.add(item)
                }
            }
            dohKeepAlivePool.clear()
        }
        toClose.forEach { it.closeQuietly() }
    }

    private fun borrowDohConn(session: H2ConnectSession, targetIp: String): PooledDohConn? {
        val key = "${System.identityHashCode(session)}:$targetIp"
        synchronized(dohPoolLock) {
            val q = dohKeepAlivePool[key] ?: return null
            while (true) {
                val item = q.pollFirst() ?: return null
                if (item.sessionRef === session &&
                    !item.tlsSocket.isClosed &&
                    item.tlsSocket.isConnected &&
                    !item.stream.isClosed()
                ) {
                    return item
                }
                item.closeQuietly()
            }
        }
    }

    private fun releaseDohConn(conn: PooledDohConn) {
        if (!isRunning.get() ||
            conn.sessionRef !== activeH2Session ||
            !conn.sessionRef.isAlive() ||
            conn.tlsSocket.isClosed ||
            conn.stream.isClosed()
        ) {
            conn.closeQuietly()
            return
        }
        val key = "${System.identityHashCode(conn.sessionRef)}:${conn.targetIp}"
        synchronized(dohPoolLock) {
            val q = dohKeepAlivePool.getOrPut(key) { ConcurrentLinkedDeque() }
            if (q.size < 2) {
                q.offerLast(conn)
            } else {
                conn.closeQuietly()
            }
        }
    }

    private fun prewarmDohAsync() {
        submitWorker(task = {
            val session = activeH2Session ?: return@submitWorker
            if (!isRunning.get() || !session.isAlive()) return@submitWorker
            val target = inTunnelDohTargets.firstOrNull() ?: return@submitWorker
            if (borrowDohConn(session, target.ip)?.also { releaseDohConn(it) } != null) return@submitWorker
            runCatching {
                openFreshDohConn(session, target)?.let { releaseDohConn(it) }
            }
        })
    }

    private fun dialAndVerifyFastestEdgeBatch(
        batch: List<EdgeEndpoint>,
        failureReasons: MutableList<String>
    ): Triple<EdgeEndpoint, H2ConnectSession, String>? {
        if (batch.isEmpty() || !isRunning.get()) return null
        val winner = CompletableFuture<Triple<EdgeEndpoint, H2ConnectSession, String>?>()
        val remaining = AtomicInteger(batch.size)
        val batchCancel = AtomicBoolean(false)
        val winnerSession = java.util.concurrent.atomic.AtomicReference<H2ConnectSession?>(null)

        for ((idx, candidate) in batch.withIndex()) {
            val dialThread = Thread({
                try {
                    if (idx > 0) {
                        val staggerEnd = System.currentTimeMillis() + (idx * 350L)
                        while (!winner.isDone && !batchCancel.get() && isRunning.get()) {
                            val left = staggerEnd - System.currentTimeMillis()
                            if (left <= 0L) break
                            Thread.sleep(minOf(left, 50L))
                        }
                    }
                    if (winner.isDone || batchCancel.get() || !isRunning.get()) return@Thread
                    LogRepository.i("[FirefoxVpn] [3/10] Dialing edge ${candidate.host}:${candidate.port} (${candidate.countryCode}) via SOCKS5 $primarySocksHost:$primarySocksPort...", "FirefoxVpn")
                    lateinit var session: H2ConnectSession
                    session = H2ConnectSession(
                        edgeHost = candidate.host,
                        edgePort = candidate.port,
                        socksHost = primarySocksHost,
                        socksPort = primarySocksPort,
                        proxyPassProvider = { currentProxyPass },
                        runningCheck = {
                            edgeRaceSessionIsActive(
                                tunnelRunning = isRunning.get(),
                                raceCancelled = batchCancel.get() || winner.isDone,
                                isWinner = winnerSession.get() === session,
                                keepWinnerActive = keepWinningEdgeActiveAfterRace
                            )
                        },
                        warmHttp1Pool = warmHttp1Pool,
                        onPassRefused = { rejected -> refreshProxyPassOnAuthFailed(rejected) },
                        parallelDialRoutes = if (candidate.host == "127.0.0.1" || candidate.host.equals("localhost", ignoreCase = true)) 1 else 2
                    )
                    if (!session.connect()) {
                        if (isRunning.get() && !winner.isDone) {
                            val reason = session.lastFailureSummary() ?: "TCP/SOCKS5/TLS connect failed"
                            synchronized(failureReasons) {
                                failureReasons.add("${candidate.host}:${candidate.port}: $reason")
                            }
                        }
                        session.close()
                        return@Thread
                    }
                    if (!isRunning.get() || winner.isDone || batchCancel.get()) {
                        session.close()
                        return@Thread
                    }
                    LogRepository.i("[FirefoxVpn] [4/10] Edge TLS verified (${candidate.host}:${candidate.port}, ALPN=${session.negotiatedProtocol}). Testing HTTP CONNECT + HTTPS exit probe...", "FirefoxVpn")
                    val probeOutcome = verifyEdgeSessionConnectAndExitIp(session)
                    if (!isRunning.get() || winner.isDone || batchCancel.get()) {
                        session.close()
                        return@Thread
                    }
                    val exitIp = probeOutcome.exitIp
                    if (!exitIp.isNullOrBlank()) {
                        val triple = Triple(candidate, session, exitIp)
                        if (winnerSession.compareAndSet(null, session)) {
                            if (winner.complete(triple)) {
                                batchCancel.set(true)
                            } else {
                                winnerSession.compareAndSet(session, null)
                                session.close()
                            }
                        } else {
                            session.close()
                        }
                    } else {
                        val reason = probeOutcome.failureReason ?: session.lastFailureSummary() ?: "Unknown CONNECT/probe error"
                        synchronized(failureReasons) {
                            failureReasons.add("${candidate.host}:${candidate.port}: $reason")
                        }
                        LogRepository.w("[FirefoxVpn] Edge ${candidate.host}:${candidate.port} failed after TLS (${session.negotiatedProtocol}): $reason", "FirefoxVpn")
                        session.close()
                    }
                } catch (_: InterruptedException) {
                } catch (t: Throwable) {
                    // Never let an edge-race failure escape the thread: on Android an uncaught
                    // Throwable terminates the whole process right at the connect stage.
                    runCatching {
                        synchronized(failureReasons) {
                            failureReasons.add(
                                "${candidate.host}:${candidate.port}: edge race error (${t.javaClass.simpleName}: ${t.message})"
                            )
                        }
                    }
                    logFirefoxThreadFailure("Edge race ${candidate.host}:${candidate.port}", t)
                } finally {
                    runCatching {
                        if (remaining.decrementAndGet() == 0 && !winner.isDone) {
                            winner.complete(null)
                        }
                    }
                }
            }, "FirefoxVpn-EdgeRace-$idx").apply {
                isDaemon = true
                start()
            }
            if (batch.size == 1) {
                dialThread.join()
            }
        }

        val deadline = System.currentTimeMillis() + 20_000L
        while (!winner.isDone) {
            if (!isRunning.get()) {
                batchCancel.set(true)
                winner.complete(null)
                break
            }
            val left = deadline - System.currentTimeMillis()
            if (left <= 0L) {
                batchCancel.set(true)
                winner.complete(null)
                break
            }
            runCatching { winner.get(minOf(left, 200L), TimeUnit.MILLISECONDS) }
        }
        return runCatching { winner.getNow(null) }.getOrNull()
    }

    fun start(): Boolean {
        if (isRunning.get() && isHealthy()) return true
        stopInternal()
        isRunning.set(true)
        verifiedExitIp = null
        lastErrorMessage = null
        h1EdgeConnectVerified = false
        refusedUdpPortsUntilMs.clear()

        val cleanToken = token.trim()
        rawCredentialToken = cleanToken
        if (cleanToken.isBlank()) {
            lastErrorMessage = "Firefox VPN token is empty. Please sign in with Firefox WebView or enter a token."
            LogRepository.e("[FirefoxVpn] $lastErrorMessage", "FirefoxVpn")
            isRunning.set(false)
            return false
        }

        return try {
            // [Step 1] Mint a fresh 10-minute Guardian ProxyPass JWT through Aether's Layer-1 SOCKS5 proxy.
            // Layer-1 can be reported RUNNING/validated a moment before its data plane actually
            // relays traffic (the first SOCKS5 CONNECT returns rep=1 or times out, while IP probes
            // running at the same time also time out). Wait for a real SOCKS5 CONNECT to succeed
            // and retry once when the failure is a transient transport error, instead of failing
            // the whole connect and rolling back the VPN.
            LogRepository.i("[FirefoxVpn] [1/10] Minting Guardian ProxyPass JWT via Layer-1 SOCKS5 $primarySocksHost:$primarySocksPort...", "FirefoxVpn")
            var proxyPass: String? = null
            val maxMintAttempts = 2
            var mintAttempt = 0
            while (mintAttempt < maxMintAttempts && isRunning.get()) {
                mintAttempt++
                val readyWindowMs = if (mintAttempt == 1) 10_000L else 6_000L
                val readyDeadline = System.currentTimeMillis() + readyWindowMs
                var relayReady = false
                while (isRunning.get() && System.currentTimeMillis() < readyDeadline) {
                    if (probeSocks5TunnelRelayReady(primarySocksHost, primarySocksPort, "oauth.accounts.firefox.com", 443)) {
                        relayReady = true
                        break
                    }
                    try {
                        Thread.sleep(400L)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        break
                    }
                }
                if (!isRunning.get()) break
                if (!relayReady) {
                    LogRepository.w(
                        "[FirefoxVpn] [1/10] Layer-1 SOCKS5 $primarySocksHost:$primarySocksPort is not relaying traffic yet (attempt $mintAttempt/$maxMintAttempts)",
                        "FirefoxVpn"
                    )
                }
                lastErrorMessage = null
                proxyPass = resolveLiveProxyPassJwt(
                    rawTokenOrBundle = cleanToken,
                    socksHost = primarySocksHost,
                    socksPort = primarySocksPort,
                    diagnosticSink = { diagnostic -> lastErrorMessage = diagnostic },
                    runningCheck = { isRunning.get() },
                    clientSink = { client -> activeControlClient = client }
                )
                activeControlClient = null
                if (!proxyPass.isNullOrBlank() || !isRunning.get()) break
                if (!isTransientProxyPassDiagnostic(lastErrorMessage)) break
                LogRepository.w(
                    "[FirefoxVpn] [1/10] Transient ProxyPass failure on attempt $mintAttempt/$maxMintAttempts: $lastErrorMessage",
                    "FirefoxVpn"
                )
                if (mintAttempt < maxMintAttempts) {
                    try {
                        Thread.sleep(1500L * mintAttempt)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        break
                    }
                }
            }
            if (!isRunning.get()) {
                lastErrorMessage = "Firefox VPN startup cancelled by user"
                stopInternal()
                return false
            }
            if (proxyPass.isNullOrBlank()) {
                val diagnostic = lastErrorMessage?.takeIf {
                    it.startsWith("Guardian ProxyPass") || it.startsWith("Firefox Account OAuth")
                }
                lastErrorMessage = if (diagnostic != null) {
                    "Failed to obtain Mozilla Guardian ProxyPass JWT: $diagnostic"
                } else {
                    "Failed to obtain Mozilla Guardian ProxyPass JWT (check Firefox Account VPN entitlement or region)"
                }
                LogRepository.e("[FirefoxVpn] [1/10] FAILED: $lastErrorMessage", "FirefoxVpn")
                stopInternal()
                return false
            }
            currentProxyPass = proxyPass
            val jwtMeta = describeJwtStructureSafe(proxyPass)
            LogRepository.i("[FirefoxVpn] [1/10] Guardian ProxyPass JWT ready ($jwtMeta).", "FirefoxVpn")

            // [Step 2] Resolve live Fastly/Mozilla CONNECT edge candidates from cached/live Remote Settings
            LogRepository.i("[FirefoxVpn] [2/10] Resolving Mozilla Fastly edge candidates for region '${country.trim().ifBlank { "AUTO" }}'...", "FirefoxVpn")
            val edgeCandidates = resolveCountryExitCandidates(
                countryCode = country.trim(),
                socksHost = primarySocksHost,
                socksPort = primarySocksPort,
                workingDir = workingDir,
                runningCheck = { isRunning.get() },
                clientSink = { client -> activeControlClient = client },
                strictCountrySelection = strictCountrySelection
            )
            activeControlClient = null
            cachedEdgeCandidates = edgeCandidates
            var connectedEdge: EdgeEndpoint? = null
            var preVerifiedExitIp: String? = null
            val failureReasons = mutableListOf<String>()

            val boundedCandidates = if (strictExpectedCountryCodeOrNull() != null) edgeCandidates.take(9) else edgeCandidates.take(6)
            for (batch in boundedCandidates.chunked(3)) {
                if (!isRunning.get()) {
                    lastErrorMessage = "Firefox VPN connection cancelled"
                    stopInternalAsync()
                    return false
                }
                val won = dialAndVerifyFastestEdgeBatch(batch, failureReasons)
                if (won != null) {
                    val (winEdge, winSession, winIp) = won
                    activeH2Session = winSession
                    currentEdgeHost = winEdge.host
                    currentEdgePort = winEdge.port
                    connectedEdge = winEdge
                    preVerifiedExitIp = winIp
                    warmHttp1Pool.switchEdge("${winEdge.host}:${winEdge.port}")
                    h1EdgeConnectVerified = (winSession.negotiatedProtocol == "http/1.1")
                    rememberSuccessfulEdge(winEdge)
                    LogRepository.i(
                        "[FirefoxVpn] [6/10] Edge ${winEdge.host}:${winEdge.port} VERIFIED (ALPN=${winSession.negotiatedProtocol}, Auth=${winSession.preferredAuthScheme}, Exit IP=$winIp).",
                        "FirefoxVpn"
                    )
                    break
                }
            }

            if (connectedEdge == null) {
                if (!isRunning.get()) {
                    lastErrorMessage = "Firefox VPN connection cancelled"
                    stopInternalAsync()
                    return false
                }
                lastErrorMessage = if (failureReasons.isNotEmpty()) {
                    "All Mozilla Fastly edges failed: ${failureReasons.first()}"
                } else {
                    "Could not establish TLS/HTTP2 session to Mozilla Fastly VPN edge"
                }
                LogRepository.e("[FirefoxVpn] $lastErrorMessage", "FirefoxVpn")
                stopInternal()
                return false
            }

            // [Step 7-8] Start local UDP DoH + connect-udp Relay, SOCKS5 (localListenPort = 10810), and HTTP Proxy
            LogRepository.i("[FirefoxVpn] [7/10] Starting local DoH relay, SOCKS5 (:$localListenPort), and HTTP CONNECT...", "FirefoxVpn")
            startLocalUdpDnsRelay()
            startLocalSocks5Server(localListenPort)
            val preferredHttpPort = (localListenPort - 1).takeIf { it in 1024..65535 } ?: 0
            val boundHttpPort = runCatching {
                startLocalHttpServer(preferredHttpPort)
                httpServerSocket?.localPort ?: preferredHttpPort
            }.getOrElse {
                runCatching {
                    startLocalHttpServer(0)
                    httpServerSocket?.localPort ?: 0
                }.getOrElse { err ->
                    LogRepository.w("[FirefoxVpn] Local HTTP CONNECT helper unavailable (${err.message}); continuing on SOCKS5 :$localListenPort", "FirefoxVpn")
                    0
                }
            }
            if (boundHttpPort > 0 && boundHttpPort != preferredHttpPort) {
                LogRepository.w("[FirefoxVpn] HTTP helper port $preferredHttpPort was busy; bound fallback HTTP CONNECT on :$boundHttpPort", "FirefoxVpn")
            }
            startProxyPassRenewalLoop(cleanToken)
            prewarmHttp1PoolAsync()
            prewarmDohAsync()

            var listening = false
            for (i in 1..25) {
                if (!isRunning.get()) {
                    lastErrorMessage = "Firefox VPN startup cancelled"
                    stopInternal()
                    return false
                }
                if (probePort("127.0.0.1", localListenPort)) {
                    listening = true
                    break
                }
                Thread.sleep(100)
            }

            if (!listening) {
                lastErrorMessage = "[8/10] Local Firefox VPN SOCKS5 port $localListenPort failed to open"
                LogRepository.e("[FirefoxVpn] $lastErrorMessage", "FirefoxVpn")
                stopInternal()
                return false
            }

            LogRepository.i("[FirefoxVpn] [9/10] Verifying end-to-end HTTPS data plane via local SOCKS5 127.0.0.1:$localListenPort...", "FirefoxVpn")
            val probedExitIp = verifyDataPlaneWithRetry(localListenPort, maxAttempts = 3)
            if (probedExitIp == null) {
                LogRepository.w(
                    "[FirefoxVpn] [9/10] Local SOCKS5 data-plane probe failed; keeping edge-verified exit IP $preVerifiedExitIp (tunnel may report ACTIVE while CONNECT fails)",
                    "FirefoxVpn"
                )
            }
            val exitIp = probedExitIp ?: preVerifiedExitIp
            if (exitIp != null) {
                verifiedExitIp = exitIp
                // Seed the shared IP card with the verified exit immediately so the UI never
                // displays the user's real IP while the first provider lookup is still in flight.
                runCatching {
                    val cc = strictExpectedCountryCodeOrNull() ?: connectedEdge?.countryCode?.trim().orEmpty()
                    io.github.immaghzbad.aetherst.shared.data.IpInfoRepository.updateFromExitLine(exitIp, cc, "")
                }
                LogRepository.i("[FirefoxVpn] [10/10] Firefox VPN tunnel ACTIVE & VERIFIED! Exit IP: $exitIp", "FirefoxVpn")
                true
            } else {
                lastErrorMessage = "[9/10] Firefox VPN data-plane HTTPS probe failed after local bind (${failureReasons.lastOrNull() ?: "no exit response"})"
                LogRepository.e("[FirefoxVpn] $lastErrorMessage", "FirefoxVpn")
                stopInternal()
                false
            }
        } catch (e: Exception) {
            if (!isRunning.get()) {
                lastErrorMessage = "Firefox VPN startup cancelled"
                LogRepository.i("[FirefoxVpn] Startup cancelled by user.", "FirefoxVpn")
            } else {
                lastErrorMessage = "Firefox VPN startup failed: ${e.javaClass.simpleName}: ${e.message}"
                LogRepository.e("[FirefoxVpn] $lastErrorMessage", "FirefoxVpn")
            }
            stopInternal()
            false
        } catch (t: Throwable) {
            // Errors (linkage/verify/OOM) must not escape a caller that runs on a raw
            // thread; report them as a normal startup failure instead.
            lastErrorMessage = "Firefox VPN startup failed: ${t.javaClass.simpleName}: ${t.message}"
            logFirefoxThreadFailure("startup", t)
            runCatching { stopInternal() }
            false
        }
    }

    private fun createWorkerExecutor(): ThreadPoolExecutor {
        return ThreadPoolExecutor(
            8,
            512,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            ThreadFactory { task ->
                Thread(task, "FirefoxVpn-Worker-${workerThreadCounter.incrementAndGet()}").apply {
                    isDaemon = true
                }
            },
            ThreadPoolExecutor.AbortPolicy()
        ).apply {
            allowCoreThreadTimeOut(true)
        }
    }

    private fun submitWorker(task: () -> Unit, onRejected: () -> Unit = {}) {
        // Guard every worker at the executor boundary: an uncaught Throwable on a pool
        // thread tears down the whole Android process (and the VPN service with it).
        val guarded: () -> Unit = {
            try {
                task()
            } catch (t: Throwable) {
                logFirefoxThreadFailure("Client worker", t)
            }
        }
        try {
            executor.execute(guarded)
        } catch (_: RejectedExecutionException) {
            runCatching(onRejected)
        } catch (t: Throwable) {
            logFirefoxThreadFailure("Worker submit", t)
            runCatching(onRejected)
        }
    }

    private fun dispatchClient(client: Socket, handler: (Socket) -> Unit) {
        try {
            activeClientSockets.add(client)
            submitWorker(
                task = {
                    try {
                        if (isRunning.get()) handler(client)
                    } catch (t: Throwable) {
                        logFirefoxThreadFailure("Client handler", t)
                    } finally {
                        activeClientSockets.remove(client)
                        runCatching { client.close() }
                    }
                },
                onRejected = {
                    activeClientSockets.remove(client)
                    runCatching { client.close() }
                }
            )
        } catch (t: Throwable) {
            activeClientSockets.remove(client)
            runCatching { client.close() }
            logFirefoxThreadFailure("dispatchClient", t)
        }
    }

    fun stop() {
        stopInternalAsync()
    }

    private fun stopInternalAsync() {
        val wasRunning = isRunning.getAndSet(false)
        verifiedExitIp = null
        val stopSnapshot = synchronized(workerLifecycleLock) {
            val oldExecutor = executor
            executor = createWorkerExecutor()
            val clients = activeClientSockets.toList()
            activeClientSockets.clear()
            oldExecutor.shutdownNow()
            oldExecutor to clients
        }
        val stoppedExecutor = stopSnapshot.first
        stopSnapshot.second.forEach { runCatching { it.close() } }
        val ctrlClient = activeControlClient; activeControlClient = null
        runCatching { ctrlClient?.dispatcher?.cancelAll() }
        val ren = renewalThread; renewalThread = null
        val ss = socksServerSocket; socksServerSocket = null
        val hs = httpServerSocket; httpServerSocket = null
        val us = udpRelaySocket; udpRelaySocket = null
        val h2 = activeH2Session; activeH2Session = null
        val udpStreams = udpConnectStreams.values.toList()
        udpConnectStreams.clear()
        passRefresher.reset()
        dohCache.clear()
        clearDohKeepAlivePool()

        // Close listeners before a replacement tunnel can bind the same ports or
        // let an old accept loop submit work into the replacement executor.
        runCatching { ren?.interrupt() }
        runCatching { ss?.close() }
        runCatching { hs?.close() }
        runCatching { us?.close() }
        runCatching { warmHttp1Pool.closeAll() }

        Thread({
            try {
                udpStreams.forEach { runCatching { it.close() } }
                runCatching { h2?.close() }
                runCatching { stoppedExecutor.awaitTermination(500L, TimeUnit.MILLISECONDS) }
            } catch (t: Throwable) {
                logFirefoxThreadFailure("Async stop", t)
            }
        }, "FirefoxVpn-AsyncStop").apply { isDaemon = true; start() }
        if (wasRunning) {
            LogRepository.i("[FirefoxVpn] Exit node stopped.", "FirefoxVpn")
        }
    }

    private fun stopInternal() {
        stopInternalAsync()
    }

    fun isHealthy(): Boolean {
        if (!isRunning.get() || !probePort("127.0.0.1", localListenPort)) return false
        val session = activeH2Session
        if (session != null && session.canServe()) return true
        return ensureActiveSession()?.canServe() == true
    }

    /**
     * Rotates the upstream HTTP/2 session in-place while keeping the local SOCKS5 listener
     * bound on [localListenPort] (10810), preventing port ping-pong and ECONNREFUSED races.
     */
    fun refreshUpstreamSessionInPlace(): Boolean {
        if (!isRunning.get() || !probePort("127.0.0.1", localListenPort)) return false
        synchronized(this) {
            val prev = activeH2Session
            activeH2Session = null
            runCatching { prev?.close() }
            val fresh = ensureActiveSession() ?: return false
            return fresh.isAlive()
        }
    }

    internal fun strictExpectedCountryCodeOrNull(): String? {
        if (!strictCountrySelection) return null
        val trimmed = country.trim()
        if (trimmed.isEmpty()) return "US"
        if (trimmed.equals("AUTO", ignoreCase = true) || trimmed.equals("REC", ignoreCase = true)) {
            return null
        }
        if (trimmed.contains(".") && !trimmed.contains("|")) {
            val prefix = normalizeCountryCode(trimmed.substringBefore("."))
            return if (prefix.length == 2 && prefix.all(Char::isLetter)) prefix else null
        }
        val cc = extractCountryCode(trimmed)
        return cc.takeIf { it != "AUTO" && it != "REC" && it.length == 2 && it.all(Char::isLetter) }
    }

    @Synchronized
    private fun ensureActiveSession(): H2ConnectSession? {
        val current = activeH2Session
        if (current != null && current.canServe()) return current
        if (!isRunning.get()) return null

        // GOAWAY/dead sockets must be detached before dialing. Serialize replacement
        // so concurrent local SOCKS clients cannot create competing H2 sessions.
        if (activeH2Session === current) activeH2Session = null
        clearDohKeepAlivePool()
        runCatching { current?.close() }

        val expectedCc = strictExpectedCountryCodeOrNull()
        val currentCc = expectedCc ?: normalizeEdgeCacheKey(country)
        val filteredCachedAlts = cachedEdgeCandidates
            .filter { alt ->
                val sameCurrent = alt.host.equals(currentEdgeHost, ignoreCase = true) && alt.port == currentEdgePort
                !sameCurrent && (expectedCc == null || (alt.countryCode.equals(expectedCc, ignoreCase = true) && !alt.host.equals("p.m1.fastly-masque.net", ignoreCase = true)))
            }
            .sortedBy { if (isGenericAnycastEdgeHost(it.host)) 1 else 0 }

        val candidatesToTry = buildList {
            if (currentEdgeHost.isNotBlank() && (expectedCc == null || !currentEdgeHost.equals("p.m1.fastly-masque.net", ignoreCase = true))) {
                add(EdgeEndpoint(currentEdgeHost, currentEdgePort, currentCc))
            }
            addAll(filteredCachedAlts)
        }.take(6)

        for (candidate in candidatesToTry) {
            if (!isRunning.get()) return null
            val session = H2ConnectSession(
                edgeHost = candidate.host,
                edgePort = candidate.port,
                socksHost = primarySocksHost,
                socksPort = primarySocksPort,
                proxyPassProvider = { currentProxyPass },
                runningCheck = { isRunning.get() },
                warmHttp1Pool = warmHttp1Pool,
                onPassRefused = { rejected -> refreshProxyPassOnAuthFailed(rejected) },
                // Recovery dials use a single route: this path can run repeatedly on an
                // unstable network and racing two TLS connections each time doubles the cost.
                parallelDialRoutes = 1
            )
            if (session.connect() && isRunning.get()) {
                val switched = !candidate.host.equals(currentEdgeHost, ignoreCase = true) || candidate.port != currentEdgePort
                if (expectedCc != null && (switched || isGenericAnycastEdgeHost(candidate.host))) {
                    val verifyOutcome = verifyEdgeSessionConnectAndExitIp(
                        session = session,
                        expectedCountryCode = expectedCc
                    )
                    val verifiedIp = verifyOutcome.exitIp
                    if (verifiedIp.isNullOrBlank()) {
                        LogRepository.w(
                            "[FirefoxVpn] Rejecting rotated edge ${candidate.host}:${candidate.port}: ${verifyOutcome.failureReason ?: "country verification failed"}",
                            "FirefoxVpn"
                        )
                        session.close()
                        continue
                    }
                    verifiedExitIp = verifiedIp
                    verifyOutcome.countryCode?.let { cc ->
                        IpInfoRepository.updateFromExitLine(verifiedIp, cc, candidate.host.substringBefore('.'))
                    }
                }
                currentEdgeHost = candidate.host
                currentEdgePort = candidate.port
                activeH2Session = session
                h1EdgeConnectVerified = (session.negotiatedProtocol == "http/1.1")
                if (switched) {
                    warmHttp1Pool.switchEdge("${candidate.host}:${candidate.port}")
                    LogRepository.i("[FirefoxVpn] Rotated H2 session cleanly to ${candidate.host}:${candidate.port} (${candidate.countryCode})", "FirefoxVpn")
                }
                rememberSuccessfulEdge(candidate)
                prewarmDohAsync()
                return session
            }
            session.close()
        }
        return null
    }

    private fun refreshProxyPassOnAuthFailed(rejectedToken: String): String? {
        if (!isRunning.get()) return null
        val raw = rawCredentialToken.ifBlank { token.trim() }
        if (raw.isBlank()) return null
        val fresh = passRefresher.onPassRefused(rejectedToken, currentProxyPass) {
            resolveLiveProxyPassJwt(
                rawTokenOrBundle = raw,
                socksHost = primarySocksHost,
                socksPort = primarySocksPort,
                forceRefresh = true,
                runningCheck = { isRunning.get() },
                clientSink = { client -> activeControlClient = client }
            ).also { activeControlClient = null }
        }
        if (!fresh.isNullOrBlank()) {
            currentProxyPass = fresh
            LogRepository.i("[FirefoxVpn] Refreshed ProxyPass JWT immediately after x-fastly-proxy-auth-failed", "FirefoxVpn")
        }
        return fresh
    }

    private fun rememberSuccessfulEdge(edge: EdgeEndpoint) {
        // Desktop must not pin a fallback edge from another country under the user's selection.
        val expectedCc = strictExpectedCountryCodeOrNull()
        if (expectedCc != null && !edge.countryCode.equals(expectedCc, ignoreCase = true)) {
            return
        }
        val cacheKey = expectedCc ?: if (strictCountrySelection) edge.countryCode else country.trim()
        rememberWorkingEdge(cacheKey, edge)
    }

    private fun prewarmHttp1PoolAsync() {
        val session = activeH2Session ?: return
        // Do not eagerly dial a spare TLS connection for every single data stream: that
        // doubled the number of handshakes per connection and kept the radio busy even when
        // no further connections arrived. Keep at most one warm socket and refill it at most
        // once every 2 seconds.
        val now = System.currentTimeMillis()
        if (now - lastHttp1PrewarmAtMs < 2_000L) return
        val edgeKey = "$currentEdgeHost:$currentEdgePort"
        if (warmHttp1Pool.offerIfNeeded(edgeKey)) {
            lastHttp1PrewarmAtMs = now
            submitWorker(
                task = {
                    val sock = if (isRunning.get()) runCatching { session.dialHttp1TlsSocket() }.getOrNull() else null
                    warmHttp1Pool.completeWarmup(edgeKey, sock)
                },
                onRejected = { warmHttp1Pool.completeWarmup(edgeKey, null) }
            )
        }
    }

    private fun isRetryableH2TransportFailure(session: H2ConnectSession): Boolean {
        val failure = session.lastFailureSummary()?.lowercase().orEmpty()
        if (failure.isBlank()) return false
        // HTTP policy/authentication responses are not repaired by reconnecting.
        if (Regex("""http\s+(?!-1\b)\d{3}""").containsMatchIn(failure)) return false
        return listOf(
            "http -1", "goaway", "eof", "socket closed", "connection reset",
            "timed out", "timeout", "h2 output closed", "connect write", "session is not alive"
        ).any(failure::contains)
    }

    @Synchronized
    private fun refreshFailedH2Session(failedSession: H2ConnectSession): H2ConnectSession? {
        if (!isRunning.get()) return null
        val current = activeH2Session
        if (current !== failedSession) {
            return current?.takeIf { it.isAlive() } ?: ensureActiveSession()
        }
        // Rotating the session closes every multiplexed stream on it. Doing that for each
        // failed CONNECT (blocked ports, policy refusals, or a burst of slow streams) used
        // to cascade: one refusal killed all sibling streams with HTTP -1, which triggered
        // more rotations, continuous TLS re-dials through Layer-1 and DNS/DoH stalls.
        // Only rotate when the transport is actually gone, when the session's running gate
        // is closed (alive but unusable), or when the failure is transport-related, and
        // rate-limit the transport-driven rotations.
        val now = System.currentTimeMillis()
        val alive = failedSession.isAlive()
        val usable = failedSession.canServe()
        val retryable = isRetryableH2TransportFailure(failedSession)
        if (usable && !retryable) {
            return failedSession
        }
        if (alive && usable && now - lastSessionRotateAtMs < SESSION_ROTATE_COOLDOWN_MS) {
            return failedSession
        }
        lastSessionRotateAtMs = now
        activeH2Session = null
        clearDohKeepAlivePool()
        runCatching { failedSession.close() }
        return ensureActiveSession()
    }

    private fun openDataConnectStream(session: H2ConnectSession, targetHost: String, targetPort: Int): H2Stream? {
        // Mozilla/Fastly's current exit policy only permits TCP CONNECT on 80/443.
        // Reject unsupported ports locally instead of spending time on retries the edge will reject.
        if (targetPort != 80 && targetPort != 443) {
            if (blockedTcpPortsLogged.add(targetPort)) {
                LogRepository.w("[FirefoxVpn] Blocking unsupported TCP destination port $targetPort locally (Fastly permits 80/443).", "FirefoxVpn")
            }
            return null
        }

        if (h1EdgeConnectVerified) {
            prewarmHttp1PoolAsync()
            val h1 = session.openHttp1ConnectStream(targetHost, targetPort)
            if (h1 != null) return h1
        }

        val firstAttempt = session.openConnectStream(targetHost, targetPort, timeoutMs = H2_CONNECT_TIMEOUT_MS)
        if (firstAttempt != null) {
            if (session.lastConnectUsedHttp1Fallback) h1EdgeConnectVerified = true
            return firstAttempt
        }

        // A remote GOAWAY/EOF can leave SSLSocket.isConnected=true. In that case the
        // previous code kept reusing a dead H2 transport and every SOCKS CONNECT failed.
        // Try a fresh HTTP/1.1 CONNECT, then rotate the H2 session once and retry.
        val failureSummary = session.lastFailureSummary().orEmpty().lowercase()
        if (failureSummary.contains("goaway") || failureSummary.contains("closed stream id")) {
            // Fastly's MASQUE edge retires the whole H2 connection (GOAWAY err=5
            // "closed stream id in HEADERS frame") when CONNECT streams are opened in a
            // burst - exactly what a whole-device Android TUN produces the moment the
            // tunnel goes active. One CONNECT per TLS connection (HTTP/1.1) does not hit
            // that accounting path, so prefer it for the rest of this session.
            h1EdgeConnectVerified = true
            LogRepository.w(
                "[FirefoxVpn] H2 edge retired mid-flight (${failureSummary.take(140)}); switching the data plane to HTTP/1.1 CONNECT",
                "FirefoxVpn"
            )
        }
        if (!isRunning.get() || !isRetryableH2TransportFailure(session)) return null
        val replacement = refreshFailedH2Session(session) ?: return null
        if (replacement === session) return null
        // openConnectStream itself performs the HTTP/1.1 fallback before returning null.
        return replacement.openConnectStream(targetHost, targetPort)
    }

    private fun startProxyPassRenewalLoop(rawToken: String) {
        renewalThread = thread(start = true, isDaemon = true, name = "FirefoxVPN-PassRenewal") {
            var nextDelayMs = 240_000L
            while (isRunning.get()) {
                try {
                    val deadline = System.currentTimeMillis() + nextDelayMs
                    while (isRunning.get()) {
                        val left = deadline - System.currentTimeMillis()
                        if (left <= 0L) break
                        Thread.sleep(minOf(left, 5_000L))
                    }
                    if (!isRunning.get()) break
                    val refreshed = resolveLiveProxyPassJwt(
                        rawTokenOrBundle = rawToken,
                        socksHost = primarySocksHost,
                        socksPort = primarySocksPort,
                        forceRefresh = true,
                        runningCheck = { isRunning.get() },
                        clientSink = { client -> activeControlClient = client }
                    )
                    activeControlClient = null
                    if (!refreshed.isNullOrBlank()) {
                        currentProxyPass = refreshed
                        nextDelayMs = 240_000L // Renew every 4 minutes (Guardian passes expire in 10 minutes)
                        LogRepository.i("[FirefoxVpn] Renewed Guardian ProxyPass JWT in-place.", "FirefoxVpn")
                    } else {
                        nextDelayMs = 45_000L
                    }
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    nextDelayMs = 45_000L
                } catch (t: Throwable) {
                    nextDelayMs = 45_000L
                    logFirefoxThreadFailure("Pass renewal", t)
                }
            }
        }
    }

    // =========================================================================
    // DATA PLANE: HTTP/2 (`ALPN h2`) + WARM HTTP/1.1 CONNECT POOL + SOCKS5 + DoH
    // =========================================================================

    internal fun setRunningForTest(running: Boolean) {
        isRunning.set(running)
    }

    internal fun setActiveH2SessionForTest(session: H2ConnectSession?) {
        activeH2Session = session
    }

    internal data class EdgeProbeOutcome(
        val exitIp: String? = null,
        val failureReason: String? = null,
        val countryCode: String? = null
    )

    private fun describeJwtStructureSafe(jwt: String): String {
        val parts = jwt.trim().split(".")
        if (parts.size != 3) return "segments=${parts.size}, len=${jwt.length}"
        val claims = FirefoxJwtClockPolicy.parseClaims(jwt)
        val expRemaining = claims?.expEpochSec?.let {
            (it - jwtClockPolicy.adjustedNowSeconds()).toString() + "s"
        } ?: "unknown"
        return "segments=3, len=${jwt.length}, expIn=$expRemaining, skew=${jwtClockPolicy.currentOffsetSeconds()}s"
    }

    internal fun verifyEdgeSessionConnectAndExitIp(
        session: H2ConnectSession,
        probeTargetsOverride: List<Pair<String, Int>>? = null,
        expectedCountryCode: String? = strictExpectedCountryCodeOrNull()
    ): EdgeProbeOutcome {
        val probeTargets = probeTargetsOverride ?: listOf(
            "1.1.1.1" to 443,
            "1.0.0.1" to 443,
            "www.cloudflare.com" to 443
        )
        var lastProbeFailure: String? = null
        for ((targetHost, targetPort) in probeTargets) {
            val hostHdr = targetHost
            if (!isRunning.get()) return EdgeProbeOutcome(null, "Cancelled by user")
            var stream: H2Stream? = null
            var bridgeServer: ServerSocket? = null
            try {
                stream = session.openConnectStream(targetHost, targetPort, timeoutMs = 7_500L)
                if (stream == null) {
                    return EdgeProbeOutcome(
                        exitIp = null,
                        failureReason = session.lastFailureSummary() ?: "CONNECT to $targetHost:$targetPort returned null"
                    )
                }

                // Bridge H2Stream onto an ephemeral loopback TCP socket so Android Conscrypt & Desktop JVM
                // both perform genuine TLS 1.3/1.2 with a real Socket FileDescriptor + SNI + SAN hostname check.
                bridgeServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
                val bridgePort = bridgeServer.localPort
                val activeStream = stream
                val serverRef = bridgeServer
                thread(start = true, isDaemon = true, name = "FirefoxVPN-TraceBridge") {
                    try {
                        serverRef.soTimeout = 7_000
                        serverRef.accept().use { localSock ->
                            localSock.tcpNoDelay = true
                            localSock.soTimeout = 7_000
                            val down = thread(start = true, isDaemon = true, name = "FirefoxVPN-TraceDown") {
                                try {
                                    val lOut = localSock.getOutputStream()
                                    while (!activeStream.isClosed() && isRunning.get()) {
                                        val chunk = activeStream.readChunk(6_000L) ?: break
                                        lOut.write(chunk)
                                        lOut.flush()
                                    }
                                } catch (_: Exception) {
                                } catch (t: Throwable) {
                                    logFirefoxThreadFailure("Trace down", t)
                                } finally {
                                    runCatching { localSock.shutdownOutput() }
                                }
                            }
                            try {
                                val lIn = localSock.getInputStream()
                                val buf = ByteArray(8192)
                                while (!activeStream.isClosed() && isRunning.get()) {
                                    val n = lIn.read(buf)
                                    if (n <= 0) break
                                    activeStream.write(buf, 0, n)
                                }
                            } catch (_: Exception) {
                            } finally {
                                runCatching { activeStream.close() }
                                runCatching { down.join(1000) }
                            }
                        }
                    } catch (_: Exception) {
                    } catch (t: Throwable) {
                        logFirefoxThreadFailure("Trace bridge", t)
                    } finally {
                        runCatching { serverRef.close() }
                    }
                }

                val rawBridgeSock = Socket()
                rawBridgeSock.connect(InetSocketAddress("127.0.0.1", bridgePort), 3_000)
                rawBridgeSock.soTimeout = 6_000
                val sslFactory = if (session.probeTrustManagersOverride != null) {
                    javax.net.ssl.SSLContext.getInstance("TLS").apply {
                        init(null, session.probeTrustManagersOverride, SecureRandom())
                    }.socketFactory
                } else {
                    SSLSocketFactory.getDefault() as SSLSocketFactory
                }
                val tlsSock = (sslFactory.createSocket(rawBridgeSock, hostHdr, targetPort, true) as SSLSocket).apply {
                    val params = sslParameters
                    runCatching { params.serverNames = listOf(SNIHostName(hostHdr)) }
                    runCatching { params.endpointIdentificationAlgorithm = "HTTPS" }
                    sslParameters = params
                    runCatching { javaClass.getMethod("setHostname", String::class.java).invoke(this, hostHdr) }
                    soTimeout = 4_500
                }
                tlsSock.use { ssl ->
                    ssl.startHandshake()
                    if (session.probeTrustManagersOverride == null) {
                        if (!verifySessionPeerHostname(hostHdr, ssl.session)) {
                            throw javax.net.ssl.SSLPeerUnverifiedException("HTTPS trace host verification failed for $hostHdr")
                        }
                    }
                    val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $hostHdr\r\nUser-Agent: AetherST/2.5\r\nConnection: close\r\n\r\n"
                    ssl.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                    ssl.getOutputStream().flush()
                    val text = ssl.getInputStream().bufferedReader(Charsets.US_ASCII).readText()
                    val statusLine = text.lineSequence().firstOrNull().orEmpty()
                    val ip = Regex("""(?m)^ip=(.+)$""").find(text)?.groupValues?.get(1)?.trim()
                    val loc = Regex("""(?m)^loc=(.+)$""").find(text)?.groupValues?.get(1)?.trim()?.uppercase()
                    val normalizedLoc = loc?.let(::normalizeCountryCode)
                    val normalizedExpected = expectedCountryCode
                        ?.let(::normalizeCountryCode)
                        ?.takeIf { it.isNotBlank() && it != "AUTO" && it != "REC" }
                    val countryMismatch = normalizedExpected != null &&
                        !normalizedLoc.isNullOrBlank() &&
                        !normalizedLoc.equals(normalizedExpected, ignoreCase = true)
                    LogRepository.i("[FirefoxVpn] [5/10] Exit HTTPS trace via $targetHost:$targetPort -> $statusLine, ip=${ip ?: "none"}, loc=${normalizedLoc ?: "none"}", "FirefoxVpn")
                    if (!ip.isNullOrBlank() && normalizedLoc != "IR" && !countryMismatch) {
                        return EdgeProbeOutcome(ip, null, normalizedLoc)
                    }
                    lastProbeFailure = when {
                        !ip.isNullOrBlank() && normalizedLoc == "IR" -> "HTTPS trace exit still IR (ip=$ip)"
                        !ip.isNullOrBlank() && countryMismatch -> "Exit country mismatch: expected $normalizedExpected but edge exited in $normalizedLoc (ip=$ip)"
                        else -> "HTTPS trace $targetHost:$targetPort returned '$statusLine' without ip="
                    }
                }
            } catch (e: Exception) {
                lastProbeFailure = "HTTPS trace via $targetHost:$targetPort failed: ${e.javaClass.simpleName}: ${e.message}"
                if (isRunning.get()) {
                    LogRepository.w("[FirefoxVpn] [5/10] $lastProbeFailure", "FirefoxVpn")
                }
            } catch (t: Throwable) {
                lastProbeFailure = "HTTPS trace via $targetHost:$targetPort crashed: ${t.javaClass.simpleName}: ${t.message}"
                logFirefoxThreadFailure("Exit probe $targetHost:$targetPort", t)
            } finally {
                runCatching { stream?.close() }
                runCatching { bridgeServer?.close() }
            }
        }
        return EdgeProbeOutcome(
            exitIp = null,
            failureReason = lastProbeFailure ?: "CONNECT accepted but HTTPS exit probe failed"
        )
    }

    internal data class H2DecodedHeaders(
        val status: Int,
        val headers: Map<String, String>
    )

    internal class H2ConnectSession(
        val edgeHost: String,
        val edgePort: Int,
        val socksHost: String,
        val socksPort: Int,
        val proxyPassProvider: () -> String,
        private val runningCheck: () -> Boolean = { true },
        private val directTcpWithoutSocks: Boolean = false,
        private val edgeTrustManagersOverride: Array<javax.net.ssl.TrustManager>? = null,
        val probeTrustManagersOverride: Array<javax.net.ssl.TrustManager>? = null,
        private val warmHttp1Pool: WarmHttp1TlsPool? = null,
        private val onPassRefused: ((String) -> String?)? = null,
        private val parallelDialRoutes: Int = 1
    ) {
        @Volatile var negotiatedProtocol: String = "h2"
            private set

        // Set when the most recent CONNECT request succeeded through the HTTP/1.1
        // fallback. The owning FirefoxVpnExitTunnel uses this to prefer H1 next time.
        @Volatile var lastConnectUsedHttp1Fallback: Boolean = false
            private set

        @Volatile var preferredAuthScheme: String = "Bearer"
            private set

        @Volatile var remoteSupportsConnectProtocol: Boolean = false
            private set

        @Volatile private var lastStageFailure: String? = null
        @Volatile private var lastGoAwaySummary: String? = null
        private val hpackDynamicTable = mutableListOf<Pair<String, String>>()
        private var pendingHeadersStreamId: Int = -1
        private var pendingHeadersEndStream: Boolean = false
        private val pendingHeaderBlock = ByteArrayOutputStream()

        fun lastFailureSummary(): String? = lastStageFailure ?: lastGoAwaySummary

        private var sslSocket: SSLSocket? = null
        private var rawIn: DataInputStream? = null
        private var rawOut: OutputStream? = null
        private val writeLock = Any()
        private val windowLock = ReentrantLock()
        private val windowChanged = windowLock.newCondition()

        private fun signalWindowChange() {
            windowLock.withLock { windowChanged.signalAll() }
        }
        private val closed = AtomicBoolean(false)
        private val lifecycle = FirefoxH2SessionLifecycle()
        private val nextStreamId = AtomicInteger(1)
        private val nextDirectStreamId = AtomicInteger(1_000_001)
        private val streams = ConcurrentHashMap<Int, H2Stream>()
        private val lastFrameReceivedAtMs = AtomicLong(System.currentTimeMillis())
        private val lastPingAckAtMs = AtomicLong(System.currentTimeMillis())

        // HTTP/2 Flow Control windows (RFC 7540 Section 6.9)
        val peerInitialWindowSize = AtomicInteger(65_535)
        private val peerConnectionSendWindow = AtomicLong(65_535L)

        fun isAlive(): Boolean =
            !closed.get() && lifecycle.canOpenStreams() && sslSocket?.isClosed == false && sslSocket?.isConnected == true

        /**
         * A session is only usable when the transport is up AND its running gate is open.
         * Edge-race winners created with keepWinnerActive=false stay alive but reject every
         * CONNECT with "Cancelled by user" once the race completes, so treating isAlive()
         * alone as healthy strands the data plane with SOCKS REP=5 for every flow.
         */
        fun canServe(): Boolean = isAlive() && runningCheck()

        internal fun removeStream(streamId: Int) {
            streams.remove(streamId)
        }

        private fun verifyEdgeHostname(ssl: SSLSocket, expectedHost: String) {
            if (edgeTrustManagersOverride != null && (expectedHost == "127.0.0.1" || expectedHost.equals("localhost", ignoreCase = true))) {
                return
            }
            val session = ssl.session
            if (!verifySessionPeerHostname(expectedHost, session)) {
                val peerPrincipal = runCatching { session.peerPrincipal?.name.orEmpty() }.getOrDefault("")
                throw javax.net.ssl.SSLPeerUnverifiedException(
                    "Hostname verification failed for Mozilla edge $expectedHost (peer=$peerPrincipal)"
                )
            }
        }

        private fun dialEdgeTcpSocket(timeoutMs: Int, routes: Int = parallelDialRoutes): Socket? {
            if (!runningCheck()) return null
            val dialOnce: () -> Socket? = {
                if (!runningCheck()) null
                else if (directTcpWithoutSocks) {
                    runCatching {
                        Socket().apply { connect(InetSocketAddress(edgeHost, edgePort), timeoutMs) }
                    }.getOrNull()
                } else {
                    dialViaSocks5(socksHost, socksPort, edgeHost, edgePort, timeoutMs)
                }
            }
            return if (routes > 1) {
                raceParallelDials(routes, dialOnce)
            } else {
                dialOnce()
            }
        }

        internal fun dialHttp1TlsSocket(timeoutMs: Int = 10_000): SSLSocket? {
            // Battery: a warm socket is only a latency optimisation - never race two
            // parallel SOCKS dials (and two TLS handshakes) for it.
            val underlying = dialEdgeTcpSocket(timeoutMs, routes = 1) ?: return null
            underlying.tcpNoDelay = true
            underlying.keepAlive = true
            val ctx = if (edgeTrustManagersOverride != null) {
                SSLContext.getInstance("TLS").apply { init(null, edgeTrustManagersOverride, FirefoxEdgeTlsContexts.random) }
            } else {
                FirefoxEdgeTlsContexts.get(edgeHost)
            }
            val ssl = (ctx.socketFactory.createSocket(underlying, edgeHost, edgePort, true) as SSLSocket).apply {
                val params = sslParameters
                runCatching { params.serverNames = listOf(SNIHostName(edgeHost)) }
                runCatching { params.endpointIdentificationAlgorithm = "HTTPS" }
                runCatching { params.applicationProtocols = arrayOf("http/1.1") }
                sslParameters = params
                runCatching { javaClass.getMethod("setHostname", String::class.java).invoke(this, edgeHost) }
                runCatching { javaClass.getMethod("setApplicationProtocols", Array<String>::class.java).invoke(this, arrayOf("http/1.1")) }
                soTimeout = timeoutMs
            }
            return try {
                ssl.startHandshake()
                verifyEdgeHostname(ssl, edgeHost)
                ssl
            } catch (e: Exception) {
                runCatching { ssl.close() }
                throw e
            } catch (t: Throwable) {
                runCatching { ssl.close() }
                logFirefoxThreadFailure("HTTP/1.1 TLS dial $edgeHost:$edgePort", t)
                throw IllegalStateException("HTTP/1.1 TLS dial failed: ${t.javaClass.simpleName}: ${t.message}")
            }
        }

        fun connect(): Boolean {
            return try {
                if (!runningCheck()) {
                    lastStageFailure = "Cancelled by user"
                    return false
                }
                val underlying = dialEdgeTcpSocket(8_000)
                if (underlying == null) {
                    if (lastStageFailure.isNullOrBlank()) {
                        lastStageFailure = "SOCKS5 dial via $socksHost:$socksPort to $edgeHost:$edgePort failed"
                    }
                    return false
                }
                underlying.tcpNoDelay = true
                underlying.keepAlive = true
                underlying.soTimeout = 0

                if (!runningCheck()) {
                    runCatching { underlying.close() }
                    lastStageFailure = "Cancelled by user"
                    return false
                }

                val sslContext = if (edgeTrustManagersOverride != null) {
                    SSLContext.getInstance("TLS").apply { init(null, edgeTrustManagersOverride, FirefoxEdgeTlsContexts.random) }
                } else {
                    FirefoxEdgeTlsContexts.get(edgeHost)
                }
                val ssl = (sslContext.socketFactory.createSocket(underlying, edgeHost, edgePort, true) as SSLSocket).apply {
                    val params = sslParameters
                    runCatching { params.serverNames = listOf(SNIHostName(edgeHost)) }
                    runCatching { params.endpointIdentificationAlgorithm = "HTTPS" }
                    runCatching { params.applicationProtocols = arrayOf("h2", "http/1.1") }
                    sslParameters = params
                    runCatching {
                        javaClass.getMethod("setHostname", String::class.java).invoke(this, edgeHost)
                    }
                    runCatching {
                        javaClass.getMethod("setApplicationProtocols", Array<String>::class.java)
                            .invoke(this, arrayOf("h2", "http/1.1"))
                    }
                    soTimeout = 9_000
                }

                ssl.startHandshake()
                verifyEdgeHostname(ssl, edgeHost)
                ssl.soTimeout = 0
                val alpn = runCatching { ssl.applicationProtocol }.getOrNull()
                negotiatedProtocol = if (alpn.isNullOrBlank() || alpn == "http/1.1") "http/1.1" else "h2"

                sslSocket = ssl
                rawIn = DataInputStream(BufferedInputStream(ssl.inputStream, 65536))
                rawOut = BufferedOutputStream(ssl.outputStream, 65536)
                val connectedAt = System.currentTimeMillis()
                lastFrameReceivedAtMs.set(connectedAt)
                lastPingAckAtMs.set(connectedAt)

                if (negotiatedProtocol == "h2") {
                    sendH2PrefaceAndSettings()
                    startH2ReaderLoop()
                    startH2KeepaliveLoop()
                }
                true
            } catch (e: Exception) {
                if (!runningCheck() || closed.get()) {
                    lastStageFailure = "Cancelled by user"
                } else {
                    lastStageFailure = "TLS/Verify failed (${e.javaClass.simpleName}): ${e.message}"
                    LogRepository.w("[FirefoxVpn] Edge TLS handshake/verification to $edgeHost:$edgePort failed: ${e.javaClass.simpleName}: ${e.message}", "FirefoxVpn")
                }
                runCatching { close() }
                false
            } catch (t: Throwable) {
                // LinkageError / VerifyError from platform TLS classes must fail this edge,
                // not kill the process on Android.
                runCatching {
                    lastStageFailure = "TLS/Verify crashed (${t.javaClass.simpleName}): ${t.message}"
                    runCatching { close() }
                }
                logFirefoxThreadFailure("Edge TLS session $edgeHost:$edgePort", t)
                false
            }
        }

        private fun sendH2PrefaceAndSettings() {
            synchronized(writeLock) {
                val out = rawOut ?: return
                out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
                // SETTINGS: ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=16MiB, MAX_FRAME_SIZE=16384
                val settingsPayload = byteArrayOf(
                    0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x04, 0x01, 0x00, 0x00, 0x00,
                    0x00, 0x05, 0x00, 0x00, 0x40, 0x00
                )
                writeFrameLocked(out, type = 0x04, flags = 0x00, streamId = 0, payload = settingsPayload)
                // Connection WINDOW_UPDATE +16MiB
                writeFrameLocked(out, type = 0x08, flags = 0x00, streamId = 0, payload = byteArrayOf(0x01, 0x00, 0x00, 0x00))
                out.flush()
            }
        }

        private fun finishPendingHeaderBlock(streamId: Int, blockBytes: ByteArray, endStream: Boolean) {
            val decoded = decodeH2HeadersStateful(blockBytes, 0, blockBytes.size, hpackDynamicTable)
            streams[streamId]?.onHeaders(decoded.status, decoded.headers)
            if (endStream) {
                streams[streamId]?.onRemoteClose()
            }
        }

        private fun startH2ReaderLoop() {
            thread(start = true, isDaemon = true, name = "FirefoxVPN-H2Reader") {
                val input = rawIn ?: return@thread
                try {
                    while (!closed.get()) {
                        val b0 = input.read()
                        if (b0 < 0) {
                            if (runningCheck()) {
                                lastStageFailure = "H2 connection closed by edge (EOF)"
                                LogRepository.w("[FirefoxVpn] Edge $edgeHost:$edgePort closed the H2 connection (EOF)", "FirefoxVpn")
                            }
                            break
                        }
                        val b1 = input.readUnsignedByte()
                        val b2 = input.readUnsignedByte()
                        val length = ((b0 and 0xFF) shl 16) or (b1 shl 8) or b2
                        val type = input.readUnsignedByte()
                        val flags = input.readUnsignedByte()
                        val streamId = input.readInt() and 0x7FFFFFFF

                        val payload = ByteArray(length)
                        if (length > 0) input.readFully(payload)
                        lastFrameReceivedAtMs.set(System.currentTimeMillis())

                        when (type) {
                            0x00 -> { // DATA
                                var dataOffset = 0
                                var dataLen = length
                                if ((flags and 0x08) != 0 && length > 0) {
                                    val padLen = payload[0].toInt() and 0xFF
                                    dataOffset = 1
                                    dataLen = (length - 1 - padLen).coerceAtLeast(0)
                                }
                                if (dataLen > 0) {
                                    streams[streamId]?.onData(payload.copyOfRange(dataOffset, dataOffset + dataLen))
                                }
                                if (length > 0) {
                                    sendWindowUpdate(0, length)
                                    if (streamId != 0) sendWindowUpdate(streamId, length)
                                }
                                if ((flags and 0x01) != 0) {
                                    streams[streamId]?.onRemoteClose()
                                }
                            }
                            0x01 -> { // HEADERS
                                var hdrOffset = 0
                                var hdrLen = length
                                if ((flags and 0x08) != 0 && hdrLen > 0) {
                                    val padLen = payload[0].toInt() and 0xFF
                                    hdrOffset += 1
                                    hdrLen = (hdrLen - 1 - padLen).coerceAtLeast(0)
                                }
                                if ((flags and 0x20) != 0 && hdrLen >= 5) {
                                    hdrOffset += 5
                                    hdrLen -= 5
                                }
                                val endStream = (flags and 0x01) != 0
                                val endHeaders = (flags and 0x04) != 0
                                val slice = if (hdrLen > 0 && hdrOffset + hdrLen <= payload.size) {
                                    payload.copyOfRange(hdrOffset, hdrOffset + hdrLen)
                                } else {
                                    ByteArray(0)
                                }
                                if (endHeaders) {
                                    pendingHeadersStreamId = -1
                                    pendingHeaderBlock.reset()
                                    finishPendingHeaderBlock(streamId, slice, endStream)
                                } else {
                                    pendingHeadersStreamId = streamId
                                    pendingHeadersEndStream = endStream
                                    pendingHeaderBlock.reset()
                                    pendingHeaderBlock.write(slice)
                                }
                            }
                            0x09 -> { // CONTINUATION
                                if (streamId == pendingHeadersStreamId) {
                                    pendingHeaderBlock.write(payload)
                                    if ((flags and 0x04) != 0) {
                                        val assembled = pendingHeaderBlock.toByteArray()
                                        val endStream = pendingHeadersEndStream
                                        pendingHeadersStreamId = -1
                                        pendingHeaderBlock.reset()
                                        finishPendingHeaderBlock(streamId, assembled, endStream)
                                    }
                                }
                            }
                            0x03 -> { // RST_STREAM
                                val errCode = if (payload.size >= 4) {
                                    ((payload[0].toInt() and 0xFF) shl 24) or
                                        ((payload[1].toInt() and 0xFF) shl 16) or
                                        ((payload[2].toInt() and 0xFF) shl 8) or
                                        (payload[3].toInt() and 0xFF)
                                } else -1
                                val reason = "RST_STREAM(err=$errCode)"
                                lastStageFailure = reason
                                streams.remove(streamId)?.onReset(reason)
                                signalWindowChange()
                            }
                            0x04 -> { // SETTINGS
                                if ((flags and 0x01) == 0) {
                                    var pos = 0
                                    while (pos + 6 <= payload.size) {
                                        val settingId = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
                                        val settingVal = ((payload[pos + 2].toInt() and 0xFF) shl 24) or
                                            ((payload[pos + 3].toInt() and 0xFF) shl 16) or
                                            ((payload[pos + 4].toInt() and 0xFF) shl 8) or
                                            (payload[pos + 5].toInt() and 0xFF)
                                        if (settingId == 0x04 && settingVal > 0) { // SETTINGS_INITIAL_WINDOW_SIZE
                                            val oldInit = peerInitialWindowSize.getAndSet(settingVal)
                                            val delta = settingVal.toLong() - oldInit.toLong()
                                            if (delta != 0L) {
                                                streams.values.forEach { it.addSendWindow(delta) }
                                                signalWindowChange()
                                            }
                                        } else if (settingId == 0x08) { // SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441)
                                            remoteSupportsConnectProtocol = (settingVal == 1)
                                        }
                                        pos += 6
                                    }
                                    synchronized(writeLock) {
                                        rawOut?.let {
                                            writeFrameLocked(it, type = 0x04, flags = 0x01, streamId = 0, payload = ByteArray(0))
                                            it.flush()
                                        }
                                    }
                                }
                            }
                            0x06 -> { // PING
                                if ((flags and 0x01) == 0 && payload.size == 8) {
                                    synchronized(writeLock) {
                                        rawOut?.let {
                                            writeFrameLocked(it, type = 0x06, flags = 0x01, streamId = 0, payload = payload)
                                            it.flush()
                                        }
                                    }
                                } else if ((flags and 0x01) != 0) {
                                    lastPingAckAtMs.set(System.currentTimeMillis())
                                }
                            }
                            0x07 -> { // GOAWAY
                                val lastSid = if (payload.size >= 4) {
                                    ((payload[0].toInt() and 0x7F) shl 24) or
                                        ((payload[1].toInt() and 0xFF) shl 16) or
                                        ((payload[2].toInt() and 0xFF) shl 8) or
                                        (payload[3].toInt() and 0xFF)
                                } else -1
                                val errCode = if (payload.size >= 8) {
                                    ((payload[4].toInt() and 0xFF) shl 24) or
                                        ((payload[5].toInt() and 0xFF) shl 16) or
                                        ((payload[6].toInt() and 0xFF) shl 8) or
                                        (payload[7].toInt() and 0xFF)
                                } else -1
                                val debugStr = if (payload.size > 8) {
                                    String(payload, 8, payload.size - 8, Charsets.UTF_8).trim().take(160)
                                } else ""
                                val goAwayMsg = "GOAWAY(lastStream=$lastSid, err=$errCode${if (debugStr.isNotEmpty()) ", debug=$debugStr" else ""})"
                                lastGoAwaySummary = goAwayMsg
                                lastStageFailure = goAwayMsg
                                // GOAWAY retires this connection for new streams. Field logs
                                // show Fastly err=5 ("closed stream id in HEADERS frame");
                                // close it now so future SOCKS requests dial a fresh H2 session.
                                lifecycle.retireOnGoAway()
                                if (runningCheck()) {
                                    LogRepository.w("[FirefoxVpn] Edge $edgeHost:$edgePort sent $goAwayMsg; retiring H2 session", "FirefoxVpn")
                                }
                                close()
                                break
                            }
                            0x08 -> { // WINDOW_UPDATE (RFC 7540 Section 6.9)
                                if (payload.size >= 4) {
                                    val increment = (((payload[0].toInt() and 0x7F) shl 24) or
                                        ((payload[1].toInt() and 0xFF) shl 16) or
                                        ((payload[2].toInt() and 0xFF) shl 8) or
                                        (payload[3].toInt() and 0xFF)).toLong()
                                    if (increment > 0L) {
                                        if (streamId == 0) {
                                            peerConnectionSendWindow.addAndGet(increment)
                                        } else {
                                            streams[streamId]?.addSendWindow(increment)
                                        }
                                        signalWindowChange()
                                    }
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (!closed.get() && runningCheck()) {
                        val reason = "H2 reader terminated (${e.javaClass.simpleName}: ${e.message})"
                        if (lastStageFailure.isNullOrBlank()) lastStageFailure = reason
                        LogRepository.w("[FirefoxVpn] Edge $edgeHost:$edgePort $reason", "FirefoxVpn")
                    }
                } catch (t: Throwable) {
                    runCatching {
                        if (!closed.get()) {
                            lastStageFailure = "H2 reader crashed (${t.javaClass.simpleName}: ${t.message})"
                        }
                    }
                    logFirefoxThreadFailure("H2 reader $edgeHost:$edgePort", t)
                } finally {
                    runCatching { close() }
                }
            }
        }

        private fun startH2KeepaliveLoop() {
            thread(start = true, isDaemon = true, name = "FirefoxVPN-H2Keepalive") {
                try {
                    var pingCounter = 0L
                    while (!closed.get() && runningCheck() && lifecycle.canOpenStreams()) {
                        try {
                            Thread.sleep(5_000L)
                        } catch (_: InterruptedException) {
                            break
                        }
                        if (closed.get() || !runningCheck() || !lifecycle.canOpenStreams()) break
                        val now = System.currentTimeMillis()
                        if (now - lastFrameReceivedAtMs.get() < 20_000L) continue

                        val seq = ++pingCounter
                        val pingBytes = ByteArray(8) { i -> ((seq ushr (56 - i * 8)) and 0xFF).toByte() }
                        val ackBefore = lastPingAckAtMs.get()
                        val sentOk = runCatching {
                            synchronized(writeLock) {
                                val out = rawOut ?: return@runCatching false
                                writeFrameLocked(out, type = 0x06, flags = 0x00, streamId = 0, payload = pingBytes)
                                out.flush()
                                true
                            }
                        }.getOrDefault(false)
                        if (!sentOk) {
                            lastStageFailure = "H2 keepalive PING write failed"
                            close()
                            break
                        }

                        val ackDeadline = System.currentTimeMillis() + 5_000L
                        while (!closed.get() && runningCheck() && System.currentTimeMillis() < ackDeadline) {
                            if (lastPingAckAtMs.get() > ackBefore || lastFrameReceivedAtMs.get() >= now) {
                                break
                            }
                            runCatching { Thread.sleep(200L) }
                        }
                        if (!closed.get() && runningCheck() &&
                            lastPingAckAtMs.get() <= ackBefore &&
                            (System.currentTimeMillis() - lastFrameReceivedAtMs.get()) >= 25_000L
                        ) {
                            lastStageFailure = "H2 keepalive PING timeout (25s idle without peer response)"
                            LogRepository.w("[FirefoxVpn] Edge $edgeHost:$edgePort H2 keepalive timed out; closing stale session", "FirefoxVpn")
                            close()
                            break
                        }
                    }
                } catch (t: Throwable) {
                    runCatching {
                        if (!closed.get()) {
                            lastStageFailure = "H2 keepalive crashed (${t.javaClass.simpleName}: ${t.message})"
                            close()
                        }
                    }
                    logFirefoxThreadFailure("H2 keepalive $edgeHost:$edgePort", t)
                }
            }
        }

        fun openHttp1ConnectStream(targetHost: String, targetPort: Int, timeoutMs: Long = 10_000L): H2Stream? {
            if (!runningCheck()) return null
            val authority = if (targetHost.contains(":") && !targetHost.startsWith("[")) {
                "[$targetHost]:$targetPort"
            } else {
                "$targetHost:$targetPort"
            }
            val edgeKey = "$edgeHost:$edgePort"
            var passRefreshedOnce = false

            while (runningCheck()) {
                val tokenVal = proxyPassProvider().trim()
                val schemes = firefoxHttp1ConnectAuthSchemes(edgeHost, edgePort, preferredAuthScheme)
                var sawFastlyAuthFailure = false

                for (scheme in schemes) {
                    if (!runningCheck()) return null
                    val authHeaderVal = if (tokenVal.startsWith("ProxyPass ", ignoreCase = true) || tokenVal.startsWith("Bearer ", ignoreCase = true)) {
                        tokenVal
                    } else {
                        "$scheme $tokenVal"
                    }

                    // Try a pre-warmed HTTP/1.1 TLS socket first (foxhole-vpn 2s grace), then fresh dial if needed
                    val borrowedWarm = warmHttp1Pool?.borrow(edgeKey)
                    val attempts = if (borrowedWarm != null) listOf(borrowedWarm, null) else listOf(null)
                    for (warmCandidate in attempts) {
                        if (!runningCheck()) {
                            runCatching { warmCandidate?.close() }
                            return null
                        }
                        var ssl: SSLSocket? = warmCandidate
                        val isWarmAttempt = warmCandidate != null
                        try {
                            if (ssl == null) {
                                ssl = dialHttp1TlsSocket(timeoutMs.toInt()) ?: continue
                            } else {
                                ssl.soTimeout = minOf(timeoutMs.toInt(), 2_500)
                            }
                            val sIn = BufferedInputStream(ssl.inputStream, 32768)
                            val sOut = BufferedOutputStream(ssl.outputStream, 32768)
                            val req = buildString {
                                append("CONNECT $authority HTTP/1.1\r\n")
                                append("Host: $authority\r\n")
                                append("Proxy-Authorization: $authHeaderVal\r\n")
                                append("User-Agent: $MOZILLA_VPN_UA\r\n")
                                append("Proxy-Connection: Keep-Alive\r\n\r\n")
                            }
                            sOut.write(req.toByteArray(Charsets.US_ASCII))
                            sOut.flush()

                            val statusLine = readAsciiLine(sIn) ?: run {
                                lastStageFailure = "HTTP/1.1 CONNECT $authority ($scheme): empty response/EOF"
                                runCatching { ssl.close() }
                                if (isWarmAttempt) continue else break
                            }
                            val respHeaders = linkedMapOf<String, String>()
                            while (true) {
                                val line = readAsciiLine(sIn) ?: break
                                if (line.isEmpty()) break
                                val idx = line.indexOf(':')
                                if (idx > 0) {
                                    respHeaders[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
                                }
                            }
                            val proxyAuth = respHeaders["proxy-authenticate"].orEmpty()
                            val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: -1
                            if (code in 200..299) {
                                preferredAuthScheme = scheme
                                ssl.soTimeout = 0
                                val streamId = nextDirectStreamId.getAndAdd(2)
                                val stream = H2Stream(
                                    streamId,
                                    this,
                                    directSocket = ssl,
                                    directOut = sOut,
                                    directIn = sIn
                                )
                                return stream
                            } else {
                                if (extractFastlyAuthFailed(respHeaders)) {
                                    sawFastlyAuthFailure = true
                                }
                                lastStageFailure = "HTTP/1.1 CONNECT $authority ($scheme) -> '$statusLine'${if (proxyAuth.isNotEmpty()) ", proxy-authenticate=$proxyAuth" else ""}"
                                if (runningCheck()) {
                                    LogRepository.w("[FirefoxVpn] $lastStageFailure", "FirefoxVpn")
                                }
                                runCatching { ssl.close() }
                                break
                            }
                        } catch (e: Exception) {
                            if (runningCheck() && !isWarmAttempt) {
                                lastStageFailure = "HTTP/1.1 CONNECT $authority ($scheme) failed: ${e.javaClass.simpleName}: ${e.message}"
                            }
                            runCatching { ssl?.close() }
                            if (isWarmAttempt) continue else break
                        }
                    }
                    // Try the next supported auth scheme before refreshing a rejected pass.
                }

                if (sawFastlyAuthFailure && !passRefreshedOnce && onPassRefused != null) {
                    passRefreshedOnce = true
                    val fresh = onPassRefused.invoke(tokenVal)
                    if (!fresh.isNullOrBlank()) continue
                }
                break
            }
            return null
        }

        fun openConnectStream(targetHost: String, targetPort: Int, timeoutMs: Long = 10_000L): H2Stream? {
            lastConnectUsedHttp1Fallback = false
            if (!isAlive() || !runningCheck()) {
                if (lastStageFailure.isNullOrBlank()) {
                    lastStageFailure = if (!runningCheck()) "Cancelled by user" else (lastGoAwaySummary ?: "H2 session is not alive")
                }
                return null
            }
            if (negotiatedProtocol != "h2") {
                return openHttp1ConnectStream(targetHost, targetPort, timeoutMs)
            }
            val authority = if (targetHost.contains(":") && !targetHost.startsWith("[")) {
                "[$targetHost]:$targetPort"
            } else {
                "$targetHost:$targetPort"
            }

            val isFastlyMasque = edgeHost.contains("fastly-masque.net", ignoreCase = true) || edgePort == 2499
            var passRefreshedOnce = false
            while (runningCheck()) {
                val tokenVal = proxyPassProvider().trim()
                val schemes = if (isFastlyMasque) {
                    listOf("Bearer")
                } else if (preferredAuthScheme == "ProxyPass") {
                    listOf("ProxyPass", "Bearer")
                } else {
                    listOf("Bearer", "ProxyPass")
                }
                var sawFastlyAuthFailure = false

                for ((schemeIdx, scheme) in schemes.withIndex()) {
                    if (!runningCheck() || !isAlive()) {
                        lastStageFailure = if (!runningCheck()) "Cancelled by user" else (lastGoAwaySummary ?: "H2 session is not alive")
                        return null
                    }

                    val authHeaderVal = if (tokenVal.startsWith("ProxyPass ", ignoreCase = true) || tokenVal.startsWith("Bearer ", ignoreCase = true)) {
                        tokenVal
                    } else {
                        "$scheme $tokenVal"
                    }
                    val out = ByteArrayOutputStream(256)
                    writeHpackLiteralHeader(out, ":method", "CONNECT")
                    writeHpackLiteralHeader(out, ":authority", authority)
                    writeHpackLiteralHeader(out, "proxy-authorization", authHeaderVal)
                    writeHpackLiteralHeader(out, "user-agent", MOZILLA_VPN_UA)
                    val hpack = out.toByteArray()

                    var allocatedStreamId = -1
                    val stream: H2Stream
                    try {
                        // CRITICAL: Allocate streamId, register stream, and transmit HEADERS atomically
                        // under writeLock so concurrent threads never send out-of-order stream IDs
                        // (which triggers Fastly HTTP/2 GOAWAY err=5 "closed stream id in HEADERS frame").
                        synchronized(writeLock) {
                            if (!isAlive() || !runningCheck()) {
                                throw IllegalStateException(lastGoAwaySummary ?: "H2 session closed before HEADERS write")
                            }
                            val raw = rawOut ?: throw IllegalStateException("H2 output closed")
                            allocatedStreamId = nextStreamId.getAndAdd(2)
                            stream = H2Stream(allocatedStreamId, this)
                            streams[allocatedStreamId] = stream
                            writeFrameLocked(raw, type = 0x01, flags = 0x04, streamId = allocatedStreamId, payload = hpack)
                            raw.flush()
                        }
                    } catch (e: Exception) {
                        if (allocatedStreamId > 0) streams.remove(allocatedStreamId)
                        lastStageFailure = "H2 CONNECT write to $authority ($scheme) failed: ${e.message}${if (lastGoAwaySummary != null) " [$lastGoAwaySummary]" else ""}"
                        if (runningCheck()) {
                            LogRepository.w("[FirefoxVpn] $lastStageFailure", "FirefoxVpn")
                        }
                        return null
                    }
                    val streamId = allocatedStreamId

                    val status = stream.awaitResponseStatus(timeoutMs)
                    if (status == -1) {
                        val detail = stream.resetReason
                            ?: if (!isAlive()) "session closed while waiting" else "no response within ${timeoutMs}ms"
                        lastStageFailure = "H2 CONNECT to $authority ($scheme) failed: $detail"
                        streams.remove(streamId)
                        if (runningCheck()) {
                            LogRepository.w("[FirefoxVpn] $lastStageFailure", "FirefoxVpn")
                        }
                        break
                    }
                    if (status in 200..299) {
                        preferredAuthScheme = scheme
                        return stream
                    }
                    // Briefly collect any error DATA frame (e.g. "parsing JWT failed") before sending RST_STREAM
                    val bodySnippet = if (status > 0) {
                        val errChunk = stream.readChunk(180L)
                        errChunk?.let { String(it, Charsets.UTF_8).replace(Regex("""\s+"""), " ").trim().take(160) }.orEmpty()
                    } else ""
                    val respHeaders = stream.responseHeaders
                    if (extractFastlyAuthFailed(respHeaders)) {
                        sawFastlyAuthFailure = true
                    }
                    val proxyAuth = respHeaders["proxy-authenticate"]?.take(120)
                    val contentType = respHeaders["content-type"]?.take(60)
                    val resetDetail = stream.resetReason ?: lastGoAwaySummary
                    lastStageFailure = buildString {
                        append("H2 CONNECT to $authority ($scheme) rejected: HTTP $status")
                        if (!proxyAuth.isNullOrBlank()) append(", proxy-authenticate=$proxyAuth")
                        if (!contentType.isNullOrBlank()) append(", content-type=$contentType")
                        if (bodySnippet.isNotBlank()) append(", body=\"$bodySnippet\"")
                        if (!resetDetail.isNullOrBlank()) append(", detail=$resetDetail")
                    }
                    streams.remove(streamId)
                    if (status > 0 && isAlive()) {
                        sendRstStream(streamId)
                    }
                    if (runningCheck()) {
                        LogRepository.w("[FirefoxVpn] $lastStageFailure", "FirefoxVpn")
                    }
                    // A 502 policy denial is not an authentication failure. Do not retry it.
                    if (status == 502 && bodySnippet.contains("Destination IP Prohibited", ignoreCase = true)) {
                        return null
                    }
                    if (sawFastlyAuthFailure && !passRefreshedOnce) break
                    // Only try secondary scheme (ProxyPass) if edge explicitly returned 407 asking for ProxyPass
                    val serverRequestedProxyPass = status == 407 && proxyAuth?.contains("ProxyPass", ignoreCase = true) == true
                    if (schemeIdx == 0 && !serverRequestedProxyPass) {
                        break
                    }
                }

                if (sawFastlyAuthFailure && !passRefreshedOnce && onPassRefused != null) {
                    passRefreshedOnce = true
                    val fresh = onPassRefused.invoke(tokenVal)
                    if (!fresh.isNullOrBlank()) continue
                }
                break
            }

            // Preserve the v2.5.0–v2.5.2 data-plane fallback: Fastly may accept the
            // initial H2 probe but reject or reset subsequent CONNECT streams on H2.
            // In that case retry the same destination over a fresh HTTP/1.1 CONNECT
            // socket instead of returning SOCKS REP=5 to every application.
            val h2Failure = lastStageFailure
            if (runningCheck()) {
                LogRepository.w(
                    "[FirefoxVpn] H2 CONNECT to $authority failed; retrying with HTTP/1.1 CONNECT",
                    "FirefoxVpn"
                )
            }
            val h1Stream = openHttp1ConnectStream(targetHost, targetPort, timeoutMs)
            if (h1Stream != null) {
                lastConnectUsedHttp1Fallback = true
                LogRepository.i(
                    "[FirefoxVpn] HTTP/1.1 CONNECT fallback succeeded for $authority; preferring H1 for subsequent data streams",
                    "FirefoxVpn"
                )
                return h1Stream
            }
            if (!h2Failure.isNullOrBlank()) {
                lastStageFailure = "$h2Failure; HTTP/1.1 fallback failed"
            }
            return null
        }

        fun openConnectUdpStream(
            targetHost: String,
            targetPort: Int,
            onPortProhibited: (Int) -> Unit = {},
            timeoutMs: Long = 6_000L
        ): H2Stream? {
            if (!isAlive() || !runningCheck() || negotiatedProtocol != "h2" || !remoteSupportsConnectProtocol) {
                return null
            }
            val encodedHost = java.net.URLEncoder.encode(targetHost, "UTF-8").replace("+", "%20")
            val authority = "$edgeHost:$edgePort"
            val isFastlyMasque = edgeHost.contains("fastly-masque.net", ignoreCase = true) || edgePort == 2499
            var passRefreshedOnce = false

            while (runningCheck()) {
                val tokenVal = proxyPassProvider().trim()
                val scheme = if (isFastlyMasque) "Bearer" else preferredAuthScheme.ifBlank { "Bearer" }
                val authHeaderVal = if (tokenVal.startsWith("ProxyPass ", ignoreCase = true) || tokenVal.startsWith("Bearer ", ignoreCase = true)) {
                    tokenVal
                } else {
                    "$scheme $tokenVal"
                }

                val out = ByteArrayOutputStream(256)
                writeHpackLiteralHeader(out, ":method", "CONNECT")
                writeHpackLiteralHeader(out, ":protocol", "connect-udp")
                writeHpackLiteralHeader(out, ":scheme", "https")
                writeHpackLiteralHeader(out, ":authority", authority)
                writeHpackLiteralHeader(out, ":path", "/.well-known/masque/udp/$encodedHost/$targetPort/")
                writeHpackLiteralHeader(out, "capsule-protocol", "?1")
                writeHpackLiteralHeader(out, "proxy-authorization", authHeaderVal)
                writeHpackLiteralHeader(out, "user-agent", MOZILLA_VPN_UA)
                val hpack = out.toByteArray()

                var allocatedStreamId = -1
                val stream: H2Stream
                try {
                    synchronized(writeLock) {
                        if (!isAlive() || !runningCheck()) {
                            throw IllegalStateException("H2 session closed before connect-udp HEADERS write")
                        }
                        val raw = rawOut ?: throw IllegalStateException("H2 output closed")
                        allocatedStreamId = nextStreamId.getAndAdd(2)
                        stream = H2Stream(allocatedStreamId, this)
                        streams[allocatedStreamId] = stream
                        writeFrameLocked(raw, type = 0x01, flags = 0x04, streamId = allocatedStreamId, payload = hpack)
                        raw.flush()
                    }
                } catch (_: Exception) {
                    if (allocatedStreamId > 0) streams.remove(allocatedStreamId)
                    return null
                }
                val streamId = allocatedStreamId

                val status = stream.awaitResponseStatus(timeoutMs)
                if (status in 200..299) {
                    return stream
                }
                val respHeaders = stream.responseHeaders
                streams.remove(streamId)
                sendRstStream(streamId)
                if (respHeaders["proxy-status"]?.contains("destination_ip_prohibited", ignoreCase = true) == true) {
                    onPortProhibited(targetPort)
                    return null
                }
                if (extractFastlyAuthFailed(respHeaders) && !passRefreshedOnce && onPassRefused != null) {
                    passRefreshedOnce = true
                    val fresh = onPassRefused.invoke(tokenVal)
                    if (!fresh.isNullOrBlank()) continue
                }
                return null
            }
            return null
        }

        fun sendDataFrame(streamId: Int, data: ByteArray, offset: Int, length: Int, endStream: Boolean) {
            var pos = offset
            var remaining = length
            val stream = streams[streamId]

            if (remaining == 0 && endStream) {
                synchronized(writeLock) {
                    val out = rawOut ?: throw IllegalStateException("H2 output closed")
                    writeFrameLocked(out, type = 0x00, flags = 0x01, streamId = streamId, payload = ByteArray(0))
                    out.flush()
                }
                return
            }

            while (remaining > 0 && !closed.get()) {
                var allowed = minOf(14000, remaining)
                var reserved = false
                // Respect HTTP/2 Connection & Stream Send Window (RFC 7540 Section 6.9)
                val waitDeadline = System.currentTimeMillis() + 8_000L
                windowLock.withLock {
                    while (!closed.get() && (stream == null || !stream.isClosed())) {
                        val connWin = peerConnectionSendWindow.get()
                        val strWin = stream?.getSendWindow() ?: 65_535L
                        val minWin = minOf(connWin, strWin)
                        if (minWin > 0L) {
                            allowed = minOf(allowed.toLong(), minWin).toInt().coerceAtLeast(1)
                            peerConnectionSendWindow.addAndGet(-allowed.toLong())
                            stream?.addSendWindow(-allowed.toLong())
                            reserved = true
                            break
                        }
                        val left = waitDeadline - System.currentTimeMillis()
                        if (left <= 0L) {
                            break
                        }
                        runCatching { windowChanged.await(minOf(left, 250L), TimeUnit.MILLISECONDS) }
                    }
                }
                if (closed.get() || (stream != null && stream.isClosed())) {
                    throw java.io.IOException("H2 stream $streamId closed")
                }
                if (!reserved) {
                    throw java.io.IOException("H2 send window stalled for 8s on stream $streamId")
                }

                val isLast = (remaining - allowed == 0) && endStream
                val flags = if (isLast) 0x01 else 0x00
                val frameBytes = data.copyOfRange(pos, pos + allowed)
                synchronized(writeLock) {
                    val out = rawOut ?: throw IllegalStateException("H2 output closed")
                    writeFrameLocked(out, type = 0x00, flags = flags, streamId = streamId, payload = frameBytes)
                    out.flush()
                }
                pos += allowed
                remaining -= allowed
            }
        }

        fun sendWindowUpdate(streamId: Int, increment: Int) {
            if (increment <= 0) return
            val inc = increment and 0x7FFFFFFF
            val payload = byteArrayOf(
                ((inc ushr 24) and 0x7F).toByte(),
                ((inc ushr 16) and 0xFF).toByte(),
                ((inc ushr 8) and 0xFF).toByte(),
                (inc and 0xFF).toByte()
            )
            runCatching {
                synchronized(writeLock) {
                    val out = rawOut ?: return
                    writeFrameLocked(out, type = 0x08, flags = 0x00, streamId = streamId, payload = payload)
                    out.flush()
                }
            }
        }

        fun sendRstStream(streamId: Int) {
            streams.remove(streamId)
            val payload = byteArrayOf(0x00, 0x00, 0x00, 0x08)
            runCatching {
                synchronized(writeLock) {
                    val out = rawOut ?: return
                    writeFrameLocked(out, type = 0x03, flags = 0x00, streamId = streamId, payload = payload)
                    out.flush()
                }
            }
            signalWindowChange()
        }

        private fun writeFrameLocked(out: OutputStream, type: Int, flags: Int, streamId: Int, payload: ByteArray) {
            val len = payload.size
            val sid = streamId and 0x7FFFFFFF
            val header = byteArrayOf(
                ((len ushr 16) and 0xFF).toByte(),
                ((len ushr 8) and 0xFF).toByte(),
                (len and 0xFF).toByte(),
                (type and 0xFF).toByte(),
                (flags and 0xFF).toByte(),
                ((sid ushr 24) and 0x7F).toByte(),
                ((sid ushr 16) and 0xFF).toByte(),
                ((sid ushr 8) and 0xFF).toByte(),
                (sid and 0xFF).toByte()
            )
            out.write(header)
            if (len > 0) out.write(payload)
        }

        fun close() {
            lifecycle.retireOnGoAway()
            if (closed.getAndSet(true)) return
            streams.values.forEach { it.onReset() }
            streams.clear()
            signalWindowChange()
            runCatching { sslSocket?.close() }
            sslSocket = null
        }
    }

    internal class H2Stream(
        val streamId: Int,
        private val session: H2ConnectSession,
        private val directSocket: Socket? = null,
        private val directOut: OutputStream? = null,
        private val directIn: InputStream? = null
    ) {
        private val statusQueue = LinkedBlockingQueue<Int>(1)
        private val dataQueue = LinkedBlockingQueue<ByteArray>(2048)
        private val eofSentinel = ByteArray(0)
        private val closed = AtomicBoolean(false)
        private val remoteClosed = AtomicBoolean(false)
        private val sendWindow = AtomicLong(session.peerInitialWindowSize.get().toLong())
        @Volatile var responseHeaders: Map<String, String> = emptyMap()
            private set
        @Volatile var resetReason: String? = null
            private set

        fun isClosed(): Boolean = closed.get()

        fun getSendWindow(): Long = sendWindow.get()

        fun addSendWindow(delta: Long) {
            sendWindow.addAndGet(delta)
        }

        fun onHeaders(status: Int, headers: Map<String, String> = emptyMap()) {
            if (headers.isNotEmpty()) {
                responseHeaders = headers
            }
            statusQueue.offer(status)
        }

        fun onData(bytes: ByteArray) {
            if (!closed.get() && bytes.isNotEmpty()) {
                dataQueue.offer(bytes)
            }
        }

        fun onRemoteClose() {
            remoteClosed.set(true)
            dataQueue.offer(eofSentinel)
        }

        fun onReset(reason: String? = null) {
            if (!reason.isNullOrBlank()) resetReason = reason
            remoteClosed.set(true)
            closed.set(true)
            statusQueue.offer(-1)
            dataQueue.offer(eofSentinel)
            runCatching { directSocket?.close() }
        }

        fun awaitResponseStatus(timeoutMs: Long): Int {
            return try {
                statusQueue.poll(timeoutMs, TimeUnit.MILLISECONDS) ?: -1
            } catch (_: Exception) {
                -1
            }
        }

        fun readChunk(timeoutMs: Long = 120_000L): ByteArray? {
            val inStream = directIn
            if (inStream != null) {
                // HTTP/1.1 CONNECT tunnel: read straight from the TLS socket instead of
                // paying for a dedicated reader thread + queue per connection. This saves
                // one thread and a queue allocation for every app flow on Android.
                if (closed.get()) return null
                return try {
                    directSocket?.soTimeout = timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                    val buf = ByteArray(16 * 1024)
                    val n = inStream.read(buf)
                    if (n <= 0) {
                        closed.set(true)
                        null
                    } else if (n == buf.size) buf else buf.copyOf(n)
                } catch (_: java.net.SocketTimeoutException) {
                    null
                } catch (_: Exception) {
                    closed.set(true)
                    null
                }
            }
            if (closed.get() && dataQueue.isEmpty()) return null
            val chunk = try {
                dataQueue.poll(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            } ?: return null
            if (chunk === eofSentinel || chunk.isEmpty()) {
                closed.set(true)
                return null
            }
            return chunk
        }

        fun write(data: ByteArray, offset: Int = 0, length: Int = data.size) {
            if (closed.get()) throw IllegalStateException("Stream $streamId closed")
            if (directOut != null) {
                synchronized(directOut) {
                    directOut.write(data, offset, length)
                    directOut.flush()
                }
            } else {
                session.sendDataFrame(streamId, data, offset, length, endStream = false)
            }
        }

        fun close() {
            if (closed.getAndSet(true)) return
            if (directSocket != null) {
                runCatching { directSocket?.close() }
            } else {
                runCatching { session.sendDataFrame(streamId, ByteArray(0), 0, 0, endStream = true) }
                if (remoteClosed.get()) {
                    session.removeStream(streamId)
                } else {
                    session.sendRstStream(streamId)
                }
            }
        }
    }

    private fun startLocalSocks5Server(port: Int) {
        val server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress("127.0.0.1", port), 256)
        socksServerSocket = server

        thread(start = true, isDaemon = true, name = "FirefoxVPN-Socks5") {
            while (isRunning.get() && !server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                } catch (t: Throwable) {
                    logFirefoxThreadFailure("SOCKS5 accept", t)
                    if (!isRunning.get() || server.isClosed || t is Error) break
                    continue
                }
                dispatchClient(client, ::handleSocks5Client)
            }
        }
    }

    private fun handleSocks5Client(client: Socket) {
        try {
            client.tcpNoDelay = true
            client.soTimeout = 15_000
            val ins = DataInputStream(BufferedInputStream(client.getInputStream()))
            val out = BufferedOutputStream(client.getOutputStream())

            if (ins.read() != 0x05) {
                client.close()
                return
            }
            val nMethods = ins.readUnsignedByte()
            ins.readFully(ByteArray(nMethods))
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            if (ins.read() != 0x05) {
                client.close()
                return
            }
            val cmd = ins.readUnsignedByte()
            ins.readUnsignedByte()
            val atyp = ins.readUnsignedByte()

            val targetHost: String = when (atyp) {
                0x01 -> {
                    val ip = ByteArray(4)
                    ins.readFully(ip)
                    InetAddress.getByAddress(ip).hostAddress ?: "0.0.0.0"
                }
                0x03 -> {
                    val dLen = ins.readUnsignedByte()
                    val dBytes = ByteArray(dLen)
                    ins.readFully(dBytes)
                    String(dBytes, Charsets.UTF_8)
                }
                0x04 -> {
                    val ip6 = ByteArray(16)
                    ins.readFully(ip6)
                    InetAddress.getByAddress(ip6).hostAddress ?: "::"
                }
                else -> {
                    client.close()
                    return
                }
            }
            val targetPort = ins.readUnsignedShort()

            when (cmd) {
                0x01 -> { // CONNECT
                    if (targetPort == 53) {
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53))
                        out.flush()
                        handleTcpDnsOverDoH(ins, out)
                        return
                    }

                    // Fastly's MASQUE exit only permits TCP 80/443. Reject anything else
                    // immediately with "not allowed by ruleset" BEFORE touching the shared
                    // H2 session: a local reject must never dial/rotate the transport.
                    if (targetPort != 80 && targetPort != 443) {
                        if (blockedTcpPortsLogged.add(targetPort)) {
                            LogRepository.w("[FirefoxVpn] Blocking unsupported TCP destination port $targetPort locally (Fastly permits 80/443).", "FirefoxVpn")
                        }
                        out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        return
                    }

                    val session = ensureActiveSession()
                    if (session == null) {
                        out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        return
                    }

                    var stream = openDataConnectStream(session, targetHost, targetPort)
                    if (stream == null && (!session.canServe() || isRetryableH2TransportFailure(session))) {
                        // A stale H2 transport can reject every CONNECT while the tunnel still
                        // reports itself active. Rebuild the session once before replying
                        // "connection refused" to the TUN bridge.
                        val fresh = refreshFailedH2Session(session)
                        if (fresh != null && fresh !== session) {
                            stream = openDataConnectStream(fresh, targetHost, targetPort)
                        }
                    }
                    if (stream == null) {
                        LogRepository.w(
                            "[FirefoxVpn] SOCKS5 CONNECT $targetHost:$targetPort refused by exit (h1=$h1EdgeConnectVerified, alive=${session.isAlive()}): " +
                                (session.lastFailureSummary()?.take(180) ?: "no detail"),
                            "FirefoxVpn"
                        )
                        out.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        return
                    }

                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                    out.flush()
                    client.soTimeout = 0
                    pipeClientAndH2Stream(client, ins, out, stream)
                }
                0x03 -> { // UDP ASSOCIATE
                    val relayPort = udpRelaySocket?.localPort ?: 0
                    if (relayPort <= 0) {
                        out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        return
                    }
                    out.write(
                        byteArrayOf(
                            0x05, 0x00, 0x00, 0x01,
                            127, 0, 0, 1,
                            ((relayPort ushr 8) and 0xFF).toByte(),
                            (relayPort and 0xFF).toByte()
                        )
                    )
                    out.flush()
                    client.soTimeout = 0
                    while (isRunning.get() && !client.isClosed) {
                        if (ins.read() < 0) break
                    }
                }
                else -> {
                    out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                }
            }
        } catch (_: Exception) {
        } catch (t: Throwable) {
            logFirefoxThreadFailure("SOCKS5 client", t)
        } finally {
            runCatching { client.close() }
        }
    }

    private fun pipeClientAndH2Stream(client: Socket, ins: InputStream, out: OutputStream, stream: H2Stream) {
        val downThread = thread(start = true, isDaemon = true) {
            try {
                while (isRunning.get() && !client.isClosed) {
                    val chunk = stream.readChunk(120_000L) ?: break
                    out.write(chunk)
                    out.flush()
                }
            } catch (_: Exception) {
            } catch (t: Throwable) {
                logFirefoxThreadFailure("Client download pipe", t)
            } finally {
                runCatching { client.shutdownOutput() }
            }
        }

        try {
            val buf = ByteArray(14000)
            while (isRunning.get() && !client.isClosed) {
                val n = ins.read(buf)
                if (n <= 0) break
                stream.write(buf, 0, n)
            }
        } catch (_: Exception) {
        } finally {
            stream.close()
            runCatching { downThread.join(2000) }
            runCatching { client.close() }
        }
    }

    private fun startLocalUdpDnsRelay() {
        val ds = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        udpRelaySocket = ds
        thread(start = true, isDaemon = true, name = "FirefoxVPN-UdpDoH") {
            val buf = ByteArray(4096)
            while (isRunning.get() && !ds.isClosed) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    ds.receive(pkt)
                    val raw = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
                    val clientAddr = pkt.socketAddress
                    submitWorker(task = { handleSocks5UdpDatagram(ds, clientAddr, raw) })
                } catch (_: Exception) {
                    if (!isRunning.get() || ds.isClosed) break
                } catch (t: Throwable) {
                    logFirefoxThreadFailure("UDP DoH relay", t)
                    if (!isRunning.get() || ds.isClosed || t is Error) break
                }
            }
        }
    }

    /**
     * Tunnels allowed non-QUIC UDP flows through Firefox VPN's HTTP/2 RFC 9298 `connect-udp`
     * capsule stream (`HttpCapsuleCodec`). Never leaks UDP packets out Layer-1 directly.
     */
    private inner class UdpCapsuleRelay(
        val flowKey: String,
        val rawHeader: ByteArray,
        private val localDs: DatagramSocket,
        private val dstHost: String,
        private val dstPort: Int
    ) {
        @Volatile var clientAddr: java.net.SocketAddress? = null
        @Volatile var lastActivityMs: Long = System.currentTimeMillis()
        @Volatile private var stream: H2Stream? = null
        private val closed = AtomicBoolean(false)
        private val initializing = AtomicBoolean(false)
        private val pendingQueue = LinkedBlockingQueue<ByteArray>(64)

        fun enqueueAndSend(addr: java.net.SocketAddress, payload: ByteArray) {
            if (closed.get()) return
            clientAddr = addr
            lastActivityMs = System.currentTimeMillis()
            val s = stream
            if (s != null && !s.isClosed()) {
                runCatching { s.write(HttpCapsuleCodec.encodeDatagramCapsule(payload)) }
                    .onFailure { close() }
                return
            }
            pendingQueue.offer(payload)
            if (initializing.compareAndSet(false, true)) {
                submitWorker(task = { openAndPump() }, onRejected = { close() })
            }
        }

        private fun openAndPump() {
            try {
                val session = ensureActiveSession()
                val opened = session?.openConnectUdpStream(
                    targetHost = dstHost,
                    targetPort = dstPort,
                    onPortProhibited = { refusedPort ->
                        refusedUdpPortsUntilMs[refusedPort] = System.currentTimeMillis() + 600_000L
                    }
                )
                if (opened == null || closed.get()) {
                    close()
                    return
                }
                stream = opened
                while (!closed.get() && !opened.isClosed()) {
                    val queued = pendingQueue.poll() ?: break
                    opened.write(HttpCapsuleCodec.encodeDatagramCapsule(queued))
                }
                val accum = ByteArrayOutputStream()
                while (!closed.get() && isRunning.get() && !opened.isClosed()) {
                    val chunk = opened.readChunk(60_000L) ?: break
                    accum.write(chunk)
                    val cur = accum.toByteArray()
                    val (datagram, consumed) = HttpCapsuleCodec.decodeNextDatagram(cur, cur.size)
                    if (consumed > 0) {
                        val rem = cur.copyOfRange(consumed, cur.size)
                        accum.reset()
                        if (rem.isNotEmpty()) accum.write(rem)
                    }
                    if (datagram != null) {
                        lastActivityMs = System.currentTimeMillis()
                        val targetClient = clientAddr ?: continue
                        val reply = ByteArray(rawHeader.size + datagram.size)
                        System.arraycopy(rawHeader, 0, reply, 0, rawHeader.size)
                        System.arraycopy(datagram, 0, reply, rawHeader.size, datagram.size)
                        runCatching { localDs.send(DatagramPacket(reply, reply.size, targetClient)) }
                    }
                }
            } catch (_: Exception) {
            } finally {
                close()
            }
        }

        fun close() {
            if (closed.getAndSet(true)) return
            udpConnectStreams.remove(flowKey, this)
            pendingQueue.clear()
            runCatching { stream?.close() }
            stream = null
        }
    }

    private fun parseSocks5UdpTarget(raw: ByteArray, headerLen: Int): String? {
        if (raw.size < headerLen) return null
        return when (raw[3].toInt() and 0xFF) {
            0x01 -> InetAddress.getByAddress(raw.copyOfRange(4, 8)).hostAddress
            0x04 -> InetAddress.getByAddress(raw.copyOfRange(4, 20)).hostAddress
            0x03 -> String(raw, 5, raw[4].toInt() and 0xFF, Charsets.UTF_8)
            else -> null
        }
    }

    private fun handleSocks5UdpDatagram(ds: DatagramSocket, clientAddr: java.net.SocketAddress, raw: ByteArray) {
        if (raw.size < 10) return
        val atyp = raw[3].toInt() and 0xFF
        val headerLen = when (atyp) {
            0x01 -> 10
            0x04 -> 22
            0x03 -> 7 + (raw[4].toInt() and 0xFF)
            else -> return
        }
        if (raw.size <= headerLen) return
        val dstPort = ((raw[headerLen - 2].toInt() and 0xFF) shl 8) or (raw[headerLen - 1].toInt() and 0xFF)
        if (dstPort == 53) {
            val dnsQuery = raw.copyOfRange(headerLen, raw.size)
            val dnsResp = resolveDnsOverInTunnelDoH(dnsQuery) ?: return
            val reply = ByteArray(headerLen + dnsResp.size)
            System.arraycopy(raw, 0, reply, 0, headerLen)
            System.arraycopy(dnsResp, 0, reply, headerLen, dnsResp.size)
            runCatching { ds.send(DatagramPacket(reply, reply.size, clientAddr)) }
            return
        }

        val now = System.currentTimeMillis()
        // Drop QUIC (80/443) and Edge-prohibited UDP ports cleanly so browsers fall back to TCP
        // over Firefox VPN instead of leaking directly out Layer-1 (aligned with foxhole-vpn/src/udp.ts).
        if (HttpCapsuleCodec.isQuicOrProhibitedUdpPort(dstPort, refusedUdpPortsUntilMs, now)) {
            return
        }

        val dstHost = parseSocks5UdpTarget(raw, headerLen) ?: return
        val session = activeH2Session
        if (session == null || !session.remoteSupportsConnectProtocol) {
            return
        }

        val flowKey = "$clientAddr->$dstHost:$dstPort"
        val existing = udpConnectStreams[flowKey]
        val relay = existing ?: UdpCapsuleRelay(
            flowKey = flowKey,
            rawHeader = raw.copyOfRange(0, headerLen),
            localDs = ds,
            dstHost = dstHost,
            dstPort = dstPort
        ).also { created ->
            udpConnectStreams[flowKey] = created
            if (udpConnectStreams.size > 256) {
                val cutoff = now - 60_000L
                udpConnectStreams.entries.forEach { (k, v) ->
                    if (v.lastActivityMs < cutoff) v.close()
                }
            }
        }
        relay.enqueueAndSend(clientAddr, raw.copyOfRange(headerLen, raw.size))
    }

    private fun handleTcpDnsOverDoH(ins: DataInputStream, out: OutputStream) {
        try {
            while (isRunning.get()) {
                val qLen = try {
                    ins.readUnsignedShort()
                } catch (_: Exception) {
                    break
                }
                if (qLen <= 0 || qLen > 8192) break
                val qBytes = ByteArray(qLen)
                ins.readFully(qBytes)
                val resp = resolveDnsOverInTunnelDoH(qBytes) ?: break
                out.write((resp.size ushr 8) and 0xFF)
                out.write(resp.size and 0xFF)
                out.write(resp)
                out.flush()
            }
        } catch (_: Exception) {}
    }

    private data class InTunnelDohTarget(val ip: String, val sniHost: String, val path: String = "/dns-query")

    private val inTunnelDohTargets = listOf(
        InTunnelDohTarget("1.1.1.1", "cloudflare-dns.com"),
        InTunnelDohTarget("8.8.8.8", "dns.google"),
        InTunnelDohTarget("9.9.9.9", "dns.quad9.net")
    )

    /**
     * Resolves DNS wire queries strictly inside the active Firefox VPN H2 tunnel with
     * in-memory TTL caching + single-flight deduplication ([dohCache]), connecting directly
     * to literal IPv4 DoH resolvers (`1.1.1.1:443`, `8.8.8.8:443`, `9.9.9.9:443`) over an
     * [H2Stream] without opening loopback SOCKS sockets or invoking Android system DNS.
     */
    internal fun resolveDnsOverInTunnelDoH(dnsQuery: ByteArray): ByteArray? {
        if (!isRunning.get() || dnsQuery.size < 12) return null
        return dohCache.resolveCoalesced(dnsQuery) { q ->
            queryDirectH2DoH(q)
        }
    }

    private fun openFreshDohConn(session: H2ConnectSession, target: InTunnelDohTarget): PooledDohConn? {
        if (!isRunning.get() || !session.isAlive()) return null
        val stream = openDataConnectStream(session, target.ip, 443) ?: return null
        val adapter = H2StreamSocketAdapter(stream, readTimeoutMs = 2_800L)
        var tlsSocket: SSLSocket? = null
        return try {
            val sslFactory = if (session.probeTrustManagersOverride != null) {
                SSLContext.getInstance("TLS").apply {
                    init(null, session.probeTrustManagersOverride, SecureRandom())
                }.socketFactory
            } else {
                SSLSocketFactory.getDefault() as SSLSocketFactory
            }
            val ssl = (sslFactory.createSocket(adapter, target.sniHost, 443, true) as SSLSocket).apply {
                soTimeout = 2_800
                sslParameters = sslParameters.apply {
                    if (session.probeTrustManagersOverride == null) {
                        endpointIdentificationAlgorithm = "HTTPS"
                    }
                    runCatching { serverNames = listOf(SNIHostName(target.sniHost)) }
                }
            }
            tlsSocket = ssl
            ssl.startHandshake()
            val tlsOut = BufferedOutputStream(ssl.outputStream, 1024)
            val tlsIn = BufferedInputStream(ssl.inputStream, 4096)
            PooledDohConn(
                sessionRef = session,
                targetIp = target.ip,
                stream = stream,
                adapter = adapter,
                tlsSocket = ssl,
                tlsIn = tlsIn,
                tlsOut = tlsOut
            )
        } catch (_: Exception) {
            runCatching { tlsSocket?.close() }
            runCatching { adapter.close() }
            runCatching { stream.close() }
            null
        }
    }

    private fun executeDohOverConn(
        conn: PooledDohConn,
        target: InTunnelDohTarget,
        dnsQuery: ByteArray
    ): Pair<ByteArray?, Boolean> {
        return try {
            conn.tlsSocket.soTimeout = 2_800
            val reqHeaders = (
                "POST ${target.path} HTTP/1.1\r\n" +
                "Host: ${target.sniHost}\r\n" +
                "User-Agent: $MOZILLA_VPN_UA\r\n" +
                "Accept: application/dns-message\r\n" +
                "Content-Type: application/dns-message\r\n" +
                "Content-Length: ${dnsQuery.size}\r\n" +
                "Connection: keep-alive\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
            conn.tlsOut.write(reqHeaders)
            conn.tlsOut.write(dnsQuery)
            conn.tlsOut.flush()

            val statusLine = readAsciiLine(conn.tlsIn) ?: return null to false
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: return null to false
            var contentLength = -1
            var chunked = false
            var closeRequested = false
            while (true) {
                val line = readAsciiLine(conn.tlsIn) ?: break
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val k = line.substring(0, colon).trim().lowercase()
                    val v = line.substring(colon + 1).trim()
                    when (k) {
                        "content-length" -> contentLength = v.toIntOrNull() ?: -1
                        "transfer-encoding" -> if (v.contains("chunked", ignoreCase = true)) chunked = true
                        "connection" -> if (v.contains("close", ignoreCase = true)) closeRequested = true
                    }
                }
            }
            if (statusCode !in 200..299) return null to false

            val framedBody = chunked || contentLength >= 12
            val body = when {
                chunked -> readChunkedDohBody(conn.tlsIn)
                contentLength in 12..65_535 -> {
                    val buf = ByteArray(contentLength)
                    if (readExactDohBytes(conn.tlsIn, buf)) buf else null
                }
                else -> conn.tlsIn.readBytes().takeIf { it.size in 12..65_535 }
            } ?: return null to false

            if (body.size >= 12) {
                body[0] = dnsQuery[0]
                body[1] = dnsQuery[1]
                val reusable = !closeRequested && framedBody
                return body to reusable
            }
            null to false
        } catch (_: Exception) {
            null to false
        }
    }

    private fun queryDirectH2DoH(dnsQuery: ByteArray): ByteArray? {
        for (target in inTunnelDohTargets) {
            if (!isRunning.get()) return null
            val session = ensureActiveSession() ?: return null

            val borrowed = borrowDohConn(session, target.ip)
            if (borrowed != null) {
                val (resp, keepAlive) = executeDohOverConn(borrowed, target, dnsQuery)
                if (resp != null) {
                    if (keepAlive) releaseDohConn(borrowed) else borrowed.closeQuietly()
                    return resp
                }
                borrowed.closeQuietly()
            }

            if (!isRunning.get()) return null
            val fresh = openFreshDohConn(session, target) ?: continue
            val (resp, keepAlive) = executeDohOverConn(fresh, target, dnsQuery)
            if (resp != null) {
                if (keepAlive) releaseDohConn(fresh) else fresh.closeQuietly()
                return resp
            }
            fresh.closeQuietly()
        }
        return null
    }

    private fun readChunkedDohBody(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream()
        while (out.size() <= 65_535) {
            val sizeLine = readAsciiLine(input) ?: return null
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
            if (size == 0) {
                while (true) {
                    val trailer = readAsciiLine(input) ?: break
                    if (trailer.isEmpty()) break
                }
                return out.toByteArray().takeIf { it.size in 12..65_535 }
            }
            if (size < 0 || out.size() + size > 65_535) return null
            val chunk = ByteArray(size)
            if (!readExactDohBytes(input, chunk)) return null
            out.write(chunk)
            val crlf = ByteArray(2)
            if (!readExactDohBytes(input, crlf)) return null
        }
        return null
    }

    private fun readExactDohBytes(input: InputStream, dst: ByteArray): Boolean {
        var off = 0
        while (off < dst.size) {
            val n = input.read(dst, off, dst.size - off)
            if (n <= 0) return false
            off += n
        }
        return true
    }

    private class H2StreamSocketAdapter(
        private val stream: H2Stream,
        @Volatile private var readTimeoutMs: Long = 4_500L
    ) : Socket() {
        private val closed = AtomicBoolean(false)
        private val inStream = object : InputStream() {
            private var currentChunk: ByteArray? = null
            private var chunkPos = 0

            override fun read(): Int {
                val b = ByteArray(1)
                val n = read(b, 0, 1)
                return if (n <= 0) -1 else (b[0].toInt() and 0xFF)
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                while (currentChunk == null || chunkPos >= currentChunk!!.size) {
                    if (closed.get() || stream.isClosed()) return -1
                    val next = stream.readChunk(readTimeoutMs) ?: return -1
                    if (next.isEmpty()) return -1
                    currentChunk = next
                    chunkPos = 0
                }
                val chunk = currentChunk!!
                val toCopy = minOf(len, chunk.size - chunkPos)
                System.arraycopy(chunk, chunkPos, b, off, toCopy)
                chunkPos += toCopy
                return toCopy
            }

            override fun close() {
                this@H2StreamSocketAdapter.close()
            }
        }

        private val outStream = object : OutputStream() {
            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                stream.write(b, off, len)
            }

            override fun flush() {}

            override fun close() {
                this@H2StreamSocketAdapter.close()
            }
        }

        override fun getInputStream(): InputStream = inStream
        override fun getOutputStream(): OutputStream = outStream
        override fun isConnected(): Boolean = !closed.get() && !stream.isClosed()
        override fun isClosed(): Boolean = closed.get() || stream.isClosed()
        override fun setSoTimeout(timeout: Int) {
            if (timeout > 0) readTimeoutMs = timeout.toLong()
        }
        override fun close() {
            if (closed.compareAndSet(false, true)) {
                runCatching { stream.close() }
            }
        }
    }

    private fun startLocalHttpServer(port: Int) {
        val server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress("127.0.0.1", port), 128)
        httpServerSocket = server

        thread(start = true, isDaemon = true, name = "FirefoxVPN-HttpProxy") {
            while (isRunning.get() && !server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                } catch (t: Throwable) {
                    logFirefoxThreadFailure("HTTP proxy accept", t)
                    if (!isRunning.get() || server.isClosed || t is Error) break
                    continue
                }
                dispatchClient(client, ::handleHttpProxyClient)
            }
        }
    }

    private fun handleHttpProxyClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            client.soTimeout = 15_000
            val ins = BufferedInputStream(client.getInputStream())
            val out = BufferedOutputStream(client.getOutputStream())

            val reqLine = readAsciiLine(ins) ?: return
            while (true) {
                val h = readAsciiLine(ins) ?: break
                if (h.isEmpty()) break
            }

            val parts = reqLine.split(" ")
            if (parts.size < 2 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                out.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            val hostPort = parts[1]
            val targetHost = hostPort.substringBefore(":")
            val targetPort = hostPort.substringAfter(":", "443").toIntOrNull() ?: 443

            val session = ensureActiveSession() ?: run {
                out.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray())
                out.flush()
                return
            }

            val stream = openDataConnectStream(session, targetHost, targetPort) ?: run {
                out.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray())
                out.flush()
                return
            }

            out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
            out.flush()
            client.soTimeout = 0
            pipeClientAndH2Stream(client, ins, out, stream)
        } catch (_: Exception) {
        } catch (t: Throwable) {
            logFirefoxThreadFailure("HTTP proxy client", t)
        } finally {
            runCatching { client.close() }
        }
    }

    private fun verifyDataPlaneWithRetry(socksPort: Int, maxAttempts: Int = 4): String? {
        for (attempt in 1..maxAttempts) {
            if (!isRunning.get()) return null
            val ip = verifyDataPlane(socksPort)
            if (ip != null) return ip
            if (attempt < maxAttempts) Thread.sleep(800)
        }
        return null
    }

    private fun verifyDataPlane(socksPort: Int): String? {
        for ((targetHost, ipBytesOrNull) in listOf(
            "1.1.1.1" to byteArrayOf(1, 1, 1, 1),
            "1.0.0.1" to byteArrayOf(1, 0, 0, 1),
            "www.cloudflare.com" to null
        )) {
            if (!isRunning.get()) return null
            try {
                Socket().use { socket ->
                    socket.soTimeout = 6000
                    socket.connect(InetSocketAddress("127.0.0.1", socksPort), 2500)
                    val out = socket.getOutputStream()
                    val input = socket.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val authResp = ByteArray(2)
                    readFully(input, authResp)
                    if (authResp[0] == 0x05.toByte() && authResp[1] == 0x00.toByte()) {
                        val req = if (ipBytesOrNull != null) {
                            byteArrayOf(0x05, 0x01, 0x00, 0x01, ipBytesOrNull[0], ipBytesOrNull[1], ipBytesOrNull[2], ipBytesOrNull[3], 0x01, 0xBB.toByte())
                        } else {
                            val hb = targetHost.toByteArray(Charsets.UTF_8)
                            ByteArray(7 + hb.size).apply {
                                this[0] = 0x05; this[1] = 0x01; this[2] = 0x00; this[3] = 0x03
                                this[4] = hb.size.toByte()
                                System.arraycopy(hb, 0, this, 5, hb.size)
                                this[5 + hb.size] = 0x01
                                this[6 + hb.size] = 0xBB.toByte()
                            }
                        }
                        out.write(req)
                        out.flush()
                        val connResp = ByteArray(4)
                        readFully(input, connResp)
                        if (connResp[1] == 0x00.toByte()) {
                            when (connResp[3]) {
                                0x01.toByte() -> readFully(input, ByteArray(4 + 2))
                                0x03.toByte() -> {
                                    val len = input.read()
                                    if (len > 0) readFully(input, ByteArray(len + 2))
                                }
                                0x04.toByte() -> readFully(input, ByteArray(16 + 2))
                            }
                            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                            val ssl = (sslFactory.createSocket(socket, targetHost, 443, true) as SSLSocket).apply {
                                val params = sslParameters
                                runCatching { params.serverNames = listOf(SNIHostName(targetHost)) }
                                runCatching { params.endpointIdentificationAlgorithm = "HTTPS" }
                                sslParameters = params
                                runCatching { javaClass.getMethod("setHostname", String::class.java).invoke(this, targetHost) }
                                soTimeout = 6000
                            }
                            ssl.use { tlsSock ->
                                tlsSock.startHandshake()
                                if (!verifySessionPeerHostname(targetHost, tlsSock.session)) {
                                    throw javax.net.ssl.SSLPeerUnverifiedException("Data-plane hostname verify failed for $targetHost")
                                }
                                val httpReq = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $targetHost\r\nUser-Agent: AetherST/2.5\r\nConnection: close\r\n\r\n"
                                tlsSock.getOutputStream().write(httpReq.toByteArray(Charsets.US_ASCII))
                                tlsSock.getOutputStream().flush()
                                val text = tlsSock.getInputStream().bufferedReader(Charsets.US_ASCII).readText()
                                val ip = Regex("""(?m)^ip=(.+)$""").find(text)?.groupValues?.get(1)?.trim()
                                val loc = Regex("""(?m)^loc=(.+)$""").find(text)?.groupValues?.get(1)?.trim()?.uppercase()
                                val normalizedLoc = loc?.let(::normalizeCountryCode)
                                val expectedCc = strictExpectedCountryCodeOrNull()
                                val locMatches = expectedCc == null || normalizedLoc.isNullOrBlank() || normalizedLoc.equals(expectedCc, ignoreCase = true)
                                if (!ip.isNullOrBlank() && normalizedLoc != "IR" && locMatches) {
                                    return ip
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (isRunning.get()) {
                    LogRepository.w("[FirefoxVpn] [9/10] Data-plane HTTPS probe via $targetHost:443 failed: ${e.javaClass.simpleName}: ${e.message}", "FirefoxVpn")
                }
            }
        }
        return null
    }

    private fun probePort(host: String, port: Int): Boolean {
        return runCatching {
            Socket().use {
                it.connect(InetSocketAddress(host, port), 800)
                true
            }
        }.getOrDefault(false)
    }

    private fun readFully(stream: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val count = stream.read(buffer, offset, buffer.size - offset)
            if (count < 0) throw java.io.EOFException("Premature end of stream")
            offset += count
        }
    }

    companion object {
        private val jsonParser = Json { ignoreUnknownKeys = true }

        // Mandatory Mozilla VPN User-Agent required by vpn.mozilla.org and Remote Settings
        private const val MOZILLA_VPN_UA = "MozillaVPN/2.35.0 (sys:linux; iap:true)"
        private const val SESSION_ROTATE_COOLDOWN_MS = 6_000L
        private const val H2_CONNECT_TIMEOUT_MS = 4_000L
        private const val FIREFOX_DESKTOP_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:149.0) Gecko/20100101 Firefox/149.0"

        private const val FXA_API_BASE = "https://api.accounts.firefox.com/v1"
        private const val FXA_OAUTH_BASE = "https://oauth.accounts.firefox.com/v1"
        private const val GUARDIAN_API_BASE = "https://vpn.mozilla.org"
        private const val REMOTE_SETTINGS_URL =
            "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

        private const val FXA_SCOPE_VPN = "profile https://identity.mozilla.com/apps/vpn"

        private val FXA_CLIENT_IDS = listOf(
            "5882386c6d801776", // Official Firefox VPN proxy / Desktop FxA FPN client ID (matches WebView)
            "e6eb0d1e856335fc", // Official Mozilla VPN client ID
            "a2270f727f45f648"  // Firefox Private Network / Fenix
        )

        /**
         * Resolves live Mozilla Fastly CONNECT edge candidates (`host:port`) from Mozilla Remote Settings
         * (`vpn-serverlist` collection), falling back to official Fastly MASQUE/CONNECT aggregate hostnames
         * (`<cc>.m1.fastly-masque.net:443`).
         */
        data class FirefoxServerOption(
            val id: String,
            val countryCode: String,
            val titleFa: String,
            val titleEn: String,
            val subtitle: String
        )

        val BUILTIN_SERVER_OPTIONS: List<FirefoxServerOption> = listOf(
            FirefoxServerOption("us", "US", "آمریکا (اتوماتیک سریع‌ترین سرور)", "United States (Auto Best)", "us.m1.fastly-masque.net:2499"),
            FirefoxServerOption("de", "DE", "آلمان (فرانکفورت / برلین)", "Germany (Frankfurt / Berlin)", "muc139.m1.fastly-masque.net:2499"),
            FirefoxServerOption("nl", "NL", "هلند (آمستردام)", "Netherlands (Amsterdam)", "ehrd229.m1.fastly-masque.net:2499"),
            FirefoxServerOption("gb", "GB", "بریتانیا (لندن / منچستر)", "United Kingdom (London)", "eglc860.m1.fastly-masque.net:2499"),
            FirefoxServerOption("fr", "FR", "فرانسه (پاریس / مارسی)", "France (Paris)", "lfpb115.m1.fastly-masque.net:2499"),
            FirefoxServerOption("ch", "CH", "سوئیس (زوریخ)", "Switzerland (Zurich)", "ch.m1.fastly-masque.net:2499"),
            FirefoxServerOption("se", "SE", "سوئد (استکهلم / مالمو)", "Sweden (Stockholm)", "essb127.m1.fastly-masque.net:2499"),
            FirefoxServerOption("fi", "FI", "فنلاند (هلسینکی)", "Finland (Helsinki)", "hel141.m1.fastly-masque.net:2499"),
            FirefoxServerOption("ca", "CA", "کانادا (تورنتو / مونترال / ونکوور)", "Canada (Toronto / Vancouver)", "ca.m1.fastly-masque.net:2499"),
            FirefoxServerOption("at", "AT", "اتریش (وین)", "Austria (Vienna)", "vie63.m1.fastly-masque.net:2499"),
            FirefoxServerOption("es", "ES", "اسپانیا (مادرید)", "Spain (Madrid)", "leto235.m1.fastly-masque.net:2499"),
            FirefoxServerOption("it", "IT", "ایتالیا (میلان / رم)", "Italy (Milan / Rome)", "lime121.m1.fastly-masque.net:2499"),
            FirefoxServerOption("jp", "JP", "ژاپن (توکیو / اوزاکا)", "Japan (Tokyo / Osaka)", "rjtf770.m1.fastly-masque.net:2499"),
            FirefoxServerOption("sg", "SG", "سنگاپور (سنگاپور)", "Singapore", "wsat188.m1.fastly-masque.net:2499"),
            FirefoxServerOption("au", "AU", "استرالیا (سیدنی / ملبورن)", "Australia (Sydney)", "ysbk106.m1.fastly-masque.net:2499"),
            FirefoxServerOption("be", "BE", "بلژیک (بروکسل)", "Belgium (Brussels)", "be.m1.fastly-masque.net:2499"),
            FirefoxServerOption("dk", "DK", "دانمارک (کپنهاگ)", "Denmark (Copenhagen)", "dk.m1.fastly-masque.net:2499"),
            FirefoxServerOption("ie", "IE", "ایرلند (دوبلین)", "Ireland (Dublin)", "ie.m1.fastly-masque.net:2499"),
            FirefoxServerOption("no", "NO", "نروژ (اسلو)", "Norway (Oslo)", "no.m1.fastly-masque.net:2499"),
            FirefoxServerOption("pl", "PL", "لهستان (ورشو)", "Poland (Warsaw)", "pl.m1.fastly-masque.net:2499"),
            FirefoxServerOption("pt", "PT", "پرتغال (لیسبون)", "Portugal (Lisbon)", "pt.m1.fastly-masque.net:2499"),
            FirefoxServerOption("cz", "CZ", "جمهوری چک (پراگ)", "Czechia (Prague)", "cz.m1.fastly-masque.net:2499"),
            FirefoxServerOption("ro", "RO", "رومانی (بخارست)", "Romania (Bucharest)", "ro.m1.fastly-masque.net:2499"),
            FirefoxServerOption("bg", "BG", "بلغارستان (صوفیه)", "Bulgaria (Sofia)", "bg.m1.fastly-masque.net:2499"),
            FirefoxServerOption("hu", "HU", "مجارستان (بوداپست)", "Hungary (Budapest)", "hu.m1.fastly-masque.net:2499")
        )

        internal data class ParsedRemoteServer(
            val countryCode: String,
            val countryName: String,
            val cityName: String,
            val host: String,
            val port: Int,
            val shortName: String
        )

        internal fun parseRemoteSettingsServerList(body: String): List<ParsedRemoteServer> {
            val root = runCatching { jsonParser.parseToJsonElement(body).jsonObject }.getOrNull() ?: return emptyList()
            val dataArr = root["data"]?.jsonArray ?: return emptyList()
            val parsed = mutableListOf<ParsedRemoteServer>()
            for (recElem in dataArr) {
                val rec = recElem.jsonObject
                val rawCode = (rec["code"]?.jsonPrimitive?.content ?: rec["country"]?.jsonPrimitive?.content)?.trim()
                if (rawCode.isNullOrBlank()) continue
                val code = normalizeCountryCode(rawCode)
                val countryName = rec["name"]?.jsonPrimitive?.content ?: code
                val cities = rec["cities"]?.jsonArray ?: continue
                for (cityElem in cities) {
                    val cityObj = cityElem.jsonObject
                    val cityName = cityObj["name"]?.jsonPrimitive?.content ?: cityObj["code"]?.jsonPrimitive?.content ?: ""
                    val servers = cityObj["servers"]?.jsonArray ?: continue
                    for (srvElem in servers) {
                        val srv = srvElem.jsonObject
                        if (srv["quarantined"]?.jsonPrimitive?.booleanOrNull == true) continue
                        val srvName = srv["hostname"]?.jsonPrimitive?.content ?: srv["name"]?.jsonPrimitive?.content ?: ""
                        var connectHost: String? = null
                        var connectPort = 2499
                        val protocols = srv["protocols"]?.jsonArray
                        if (protocols != null) {
                            for (pElem in protocols) {
                                val pObj = pElem.jsonObject
                                if (pObj["name"]?.jsonPrimitive?.content?.lowercase() == "connect") {
                                    connectHost = pObj["host"]?.jsonPrimitive?.content?.trim()
                                    connectPort = pObj["port"]?.jsonPrimitive?.intOrNull ?: 2499
                                    if (!connectHost.isNullOrBlank()) break
                                }
                            }
                        }
                        if (connectHost.isNullOrBlank()) {
                            val fallbackH = (srv["host"]?.jsonPrimitive?.content ?: srv["hostname"]?.jsonPrimitive?.content)?.trim()
                            if (!fallbackH.isNullOrBlank() && fallbackH.contains(".")) {
                                connectHost = fallbackH
                                connectPort = srv["port"]?.jsonPrimitive?.intOrNull ?: 2499
                            }
                        }
                        if (!connectHost.isNullOrBlank()) {
                            parsed.add(
                                ParsedRemoteServer(
                                    countryCode = code,
                                    countryName = countryName,
                                    cityName = cityName,
                                    host = connectHost,
                                    port = connectPort,
                                    shortName = srvName.ifBlank { connectHost.substringBefore(".") }
                                )
                            )
                        }
                    }
                }
            }
            return parsed
        }

        internal fun normalizeCountryCode(raw: String): String {
            val upper = raw.trim().uppercase()
            return if (upper == "UK") "GB" else upper
        }

        internal fun isGenericAnycastEdgeHost(host: String): Boolean {
            val h = host.trim().lowercase()
            if (h == "p.m1.fastly-masque.net") return true
            return h.endsWith(".m1.fastly-masque.net") && h.substringBefore('.').length == 2
        }

        fun extractCountryCode(rawSpec: String): String {
            val trimmed = rawSpec.trim()
            if (trimmed.isEmpty()) return "US"
            if (trimmed.equals("AUTO", ignoreCase = true)) return "AUTO"
            if (trimmed.equals("REC", ignoreCase = true)) return "REC"
            if (trimmed.contains("|")) {
                val cc = trimmed.substringBefore("|").trim()
                val norm = normalizeCountryCode(cc)
                if (norm == "AUTO" || norm == "REC" || (norm.length == 2 && norm.all(Char::isLetter))) {
                    return norm
                }
            }
            if (trimmed.contains(".")) {
                val prefix = trimmed.substringBefore(".").trim()
                val norm = normalizeCountryCode(prefix)
                if (norm.length == 2 && norm.all(Char::isLetter)) return norm
                return "REC"
            }
            val code = normalizeCountryCode(trimmed.take(2))
            return if (code.length == 2 && code.all(Char::isLetter)) code else "US"
        }

        private const val REMOTE_SETTINGS_CACHE_FILE = "firefox-remote-settings.json"
        private const val REMOTE_SETTINGS_TTL_MS = 6L * 60L * 60L * 1000L
        @Volatile private var cachedRemoteSettingsBody: String? = null
        @Volatile private var cachedRemoteSettingsDir: String? = null
        @Volatile private var cachedRemoteSettingsFetchedAtMs: Long = 0L
        private val remoteSettingsRefreshInFlight = AtomicBoolean(false)
        private val lastKnownGoodEdgeByCountry = ConcurrentHashMap<String, EdgeEndpoint>()

        internal fun normalizeEdgeCacheKey(countryCode: String): String {
            val trimmed = countryCode.trim()
            if (trimmed.isBlank()) return "US"
            val rawCc = extractCountryCode(trimmed)
            return when {
                rawCc.isBlank() || rawCc == "AUTO" -> "US"
                rawCc == "UK" -> "GB"
                else -> rawCc
            }
        }

        internal fun rememberWorkingEdge(countryCode: String, edge: EdgeEndpoint) {
            lastKnownGoodEdgeByCountry[normalizeEdgeCacheKey(countryCode)] = edge
        }

        internal fun getCachedWorkingEdgeForTest(countryCode: String): EdgeEndpoint? =
            lastKnownGoodEdgeByCountry[normalizeEdgeCacheKey(countryCode)]

        internal fun clearCachesForTest() {
            cachedRemoteSettingsBody = null
            cachedRemoteSettingsDir = null
            cachedRemoteSettingsFetchedAtMs = 0L
            remoteSettingsRefreshInFlight.set(false)
            lastKnownGoodEdgeByCountry.clear()
        }

        private fun fetchAndStoreRemoteSettings(
            socksHost: String,
            socksPort: Int,
            workingDir: String?,
            timeoutSec: Long = 3L,
            runningCheck: () -> Boolean = { true },
            clientSink: ((OkHttpClient) -> Unit)? = null
        ): List<ParsedRemoteServer> {
            if (!runningCheck()) return emptyList()
            val body = runCatching {
                val client = buildClient(socksHost, socksPort, timeoutSec = timeoutSec)
                clientSink?.invoke(client)
                val req = Request.Builder()
                    .url(REMOTE_SETTINGS_URL)
                    .header("User-Agent", MOZILLA_VPN_UA)
                    .header("Accept", "application/json")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@runCatching null
                    resp.body?.string()?.takeIf { it.isNotBlank() }
                }
            }.getOrNull() ?: return emptyList()

            val parsed = parseRemoteSettingsServerList(body)
            if (parsed.isNotEmpty()) {
                val now = System.currentTimeMillis()
                cachedRemoteSettingsBody = body
                cachedRemoteSettingsDir = workingDir
                cachedRemoteSettingsFetchedAtMs = now
                if (!workingDir.isNullOrBlank()) {
                    runCatching {
                        val dir = File(workingDir)
                        if (!dir.exists()) dir.mkdirs()
                        File(dir, REMOTE_SETTINGS_CACHE_FILE).writeText(body)
                    }
                }
            }
            return parsed
        }

        private fun refreshRemoteSettingsInBackground(
            socksHost: String,
            socksPort: Int,
            workingDir: String?
        ) {
            if (!remoteSettingsRefreshInFlight.compareAndSet(false, true)) return
            thread(start = true, isDaemon = true, name = "FirefoxVPN-RemoteSettingsRefresh") {
                try {
                    fetchAndStoreRemoteSettings(socksHost, socksPort, workingDir, timeoutSec = 4L)
                } catch (t: Throwable) {
                    logFirefoxThreadFailure("Remote Settings refresh", t)
                } finally {
                    remoteSettingsRefreshInFlight.set(false)
                }
            }
        }

        private fun loadRemoteSettingsEntries(
            socksHost: String,
            socksPort: Int,
            workingDir: String?,
            runningCheck: () -> Boolean,
            clientSink: ((OkHttpClient) -> Unit)?
        ): List<ParsedRemoteServer> {
            val now = System.currentTimeMillis()
            val memBody = cachedRemoteSettingsBody
            val dirMatches = workingDir.isNullOrBlank() || cachedRemoteSettingsDir == workingDir
            if (dirMatches && !memBody.isNullOrBlank()) {
                val parsedMem = parseRemoteSettingsServerList(memBody)
                if (parsedMem.isNotEmpty()) {
                    if (now - cachedRemoteSettingsFetchedAtMs >= REMOTE_SETTINGS_TTL_MS) {
                        refreshRemoteSettingsInBackground(socksHost, socksPort, workingDir)
                    }
                    return parsedMem
                }
            }

            if (!workingDir.isNullOrBlank()) {
                val diskFile = File(workingDir, REMOTE_SETTINGS_CACHE_FILE)
                if (diskFile.isFile) {
                    val diskBody = runCatching { diskFile.readText() }.getOrNull()
                    if (!diskBody.isNullOrBlank()) {
                        val parsedDisk = parseRemoteSettingsServerList(diskBody)
                        if (parsedDisk.isNotEmpty()) {
                            val fileTs = diskFile.lastModified().takeIf { it > 0L } ?: now
                            cachedRemoteSettingsBody = diskBody
                            cachedRemoteSettingsDir = workingDir
                            cachedRemoteSettingsFetchedAtMs = fileTs
                            if (now - fileTs >= REMOTE_SETTINGS_TTL_MS) {
                                refreshRemoteSettingsInBackground(socksHost, socksPort, workingDir)
                            }
                            return parsedDisk
                        }
                    }
                }
            }

            return fetchAndStoreRemoteSettings(
                socksHost = socksHost,
                socksPort = socksPort,
                workingDir = workingDir,
                timeoutSec = 5L,
                runningCheck = runningCheck,
                clientSink = clientSink
            )
        }

        suspend fun fetchLiveServerOptions(
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020
        ): List<FirefoxServerOption> = withContext(Dispatchers.IO) {
            val combined = mutableListOf<FirefoxServerOption>()
            combined.addAll(BUILTIN_SERVER_OPTIONS)

            val live = fetchAndStoreRemoteSettings(
                socksHost = socksHost,
                socksPort = socksPort,
                workingDir = null,
                timeoutSec = 4L
            ).map { entry ->
                val cityLabel = if (entry.cityName.isNotBlank()) "${entry.countryName} - ${entry.cityName}" else entry.countryName
                FirefoxServerOption(
                    id = "${entry.countryCode.lowercase()}|${entry.host}:${entry.port}",
                    countryCode = entry.countryCode,
                    titleFa = "$cityLabel (${entry.shortName})",
                    titleEn = "$cityLabel (${entry.shortName})",
                    subtitle = "${entry.host}:${entry.port}"
                )
            }

            combined.addAll(live)
            combined.distinctBy { it.id.lowercase() }
        }

        fun resolveCountryExitCandidates(
            countryCode: String,
            socksHost: String,
            socksPort: Int,
            workingDir: String? = null,
            runningCheck: () -> Boolean = { true },
            clientSink: ((OkHttpClient) -> Unit)? = null,
            strictCountrySelection: Boolean = true
        ): List<EdgeEndpoint> {
            val results = mutableListOf<EdgeEndpoint>()
            val trimmedSpec = countryCode.trim()
            val explicitAutoSelection = trimmedSpec.equals("AUTO", ignoreCase = true) || trimmedSpec.equals("REC", ignoreCase = true)
            val isAutoSelection = explicitAutoSelection || (!strictCountrySelection && trimmedSpec.isBlank())
            val allowCrossCountryFallback = !strictCountrySelection || isAutoSelection
            val explicitHostPort = when {
                trimmedSpec.contains("|") -> trimmedSpec.substringAfter("|").trim()
                trimmedSpec.contains(".") -> trimmedSpec
                else -> null
            }
            val targetCc = if (isAutoSelection || (strictCountrySelection && trimmedSpec.isBlank())) {
                "US"
            } else {
                normalizeEdgeCacheKey(trimmedSpec)
            }
            val cachedFastEdge = if (explicitHostPort.isNullOrBlank()) {
                lastKnownGoodEdgeByCountry[targetCc]?.takeIf {
                    (allowCrossCountryFallback || it.countryCode.equals(targetCc, ignoreCase = true)) &&
                        (!strictCountrySelection || isAutoSelection || !it.host.equals("p.m1.fastly-masque.net", ignoreCase = true))
                }
            } else {
                null
            }
            if (!explicitHostPort.isNullOrBlank()) {
                val h = explicitHostPort.substringBefore(":").trim()
                val pt = explicitHostPort.substringAfter(":", "2499").toIntOrNull() ?: 2499
                if (h.isNotBlank()) {
                    results.add(EdgeEndpoint(h, pt, targetCc))
                }
            } else if (cachedFastEdge != null && !isGenericAnycastEdgeHost(cachedFastEdge.host)) {
                results.add(cachedFastEdge)
            }

            val fetched = loadRemoteSettingsEntries(
                socksHost = socksHost,
                socksPort = socksPort,
                workingDir = workingDir,
                runningCheck = runningCheck,
                clientSink = clientSink
            ).map { EdgeEndpoint(it.host, it.port, it.countryCode) }

            if (fetched.isNotEmpty()) {
                val expanded = mutableListOf<EdgeEndpoint>()
                for (entry in fetched) {
                    expanded.add(entry)
                    val isMasque = entry.host.contains("fastly-masque", ignoreCase = true)
                    if (!isMasque && entry.port != 443) {
                        expanded.add(EdgeEndpoint(entry.host, 443, entry.countryCode))
                    }
                }
                val matchingCountry = expanded
                    .filter { it.countryCode.equals(targetCc, ignoreCase = true) }
                    .sortedBy { if (isGenericAnycastEdgeHost(it.host)) 1 else 0 }
                results.addAll(matchingCountry)
                if (cachedFastEdge != null && isGenericAnycastEdgeHost(cachedFastEdge.host)) {
                    results.add(cachedFastEdge)
                }
                if (allowCrossCountryFallback) {
                    results.addAll(expanded.filter { it.countryCode.equals("REC", ignoreCase = true) })
                    results.addAll(expanded.filter { it.countryCode.equals("US", ignoreCase = true) })
                    results.addAll(expanded)
                }
            } else if (cachedFastEdge != null && isGenericAnycastEdgeHost(cachedFastEdge.host)) {
                results.add(cachedFastEdge)
            }

            // Mozilla Fastly MASQUE/CONNECT edges serve *.m1.fastly-masque.net exclusively on port 2499;
            // port 443 returns Fastly's generic default.ssl.fastly.net certificate and fails hostname checks.
            val fallbackHostsByCountry = mapOf(
                "US" to "us.m1.fastly-masque.net",
                "DE" to "muc139.m1.fastly-masque.net",
                "NL" to "ehrd229.m1.fastly-masque.net",
                "GB" to "eglc860.m1.fastly-masque.net",
                "FR" to "lfpb115.m1.fastly-masque.net",
                "CH" to "ch.m1.fastly-masque.net",
                "SE" to "essb127.m1.fastly-masque.net",
                "FI" to "hel141.m1.fastly-masque.net",
                "CA" to "ca.m1.fastly-masque.net",
                "AT" to "vie63.m1.fastly-masque.net",
                "ES" to "leto235.m1.fastly-masque.net",
                "IT" to "lime121.m1.fastly-masque.net",
                "JP" to "rjtf770.m1.fastly-masque.net",
                "SG" to "wsat188.m1.fastly-masque.net",
                "AU" to "ysbk106.m1.fastly-masque.net",
                "BE" to "be.m1.fastly-masque.net",
                "DK" to "dk.m1.fastly-masque.net",
                "IE" to "ie.m1.fastly-masque.net",
                "NO" to "no.m1.fastly-masque.net",
                "PL" to "pl.m1.fastly-masque.net",
                "PT" to "pt.m1.fastly-masque.net",
                "CZ" to "cz.m1.fastly-masque.net",
                "RO" to "ro.m1.fastly-masque.net",
                "BG" to "bg.m1.fastly-masque.net",
                "HU" to "hu.m1.fastly-masque.net"
            )
            fallbackHostsByCountry[targetCc]?.let { host ->
                results.add(EdgeEndpoint(host, 2499, targetCc))
            }
            if (allowCrossCountryFallback) {
                results.addAll(
                    listOf(
                        EdgeEndpoint("p.m1.fastly-masque.net", 2499, "REC"),
                        EdgeEndpoint("us.m1.fastly-masque.net", 2499, "US"),
                        EdgeEndpoint("muc139.m1.fastly-masque.net", 2499, "DE"),
                        EdgeEndpoint("ehrd229.m1.fastly-masque.net", 2499, "NL"),
                        EdgeEndpoint("eglc860.m1.fastly-masque.net", 2499, "GB"),
                        EdgeEndpoint("ca.m1.fastly-masque.net", 2499, "CA"),
                        EdgeEndpoint("lfpb115.m1.fastly-masque.net", 2499, "FR")
                    )
                )
            }
            return results.distinctBy { "${it.host.lowercase()}:${it.port}" }
        }

        fun resolveCountryExitHost(countryCode: String, socksHost: String, socksPort: Int): String {
            return resolveCountryExitCandidates(countryCode, socksHost, socksPort).first().host
        }

        internal data class ParsedCredentialBundle(
            val sessionTokenHex: String? = null,
            val oauthAccessToken: String? = null,
            val cachedJwt: String? = null
        )

        internal fun parseCredentialBundle(rawTokenOrBundle: String): ParsedCredentialBundle {
            var trimmed = rawTokenOrBundle.trim()
                .removePrefix("Guardian-Proxy-Pass ")
                .removePrefix("Bearer ")
                .removePrefix("bearer ")
                .trim()
            if ((trimmed.startsWith("\"") && trimmed.endsWith("\"")) ||
                (trimmed.startsWith("'") && trimmed.endsWith("'"))
            ) {
                trimmed = trimmed.substring(1, trimmed.length - 1).trim()
            }
            if (trimmed.contains("\\\"sessionToken\\\"") || trimmed.contains("\\\"access_token\\\"")) {
                trimmed = trimmed.replace("\\\"", "\"")
            }
            if (trimmed.isEmpty()) return ParsedCredentialBundle()

            var sessionTokenHex: String? = null
            var oauthAccessToken: String? = null
            var cachedJwt: String? = null
            val hex64Regex = Regex("""^[0-9a-fA-F]{64}$""")

            when {
                trimmed.startsWith("fxa:", ignoreCase = true) -> {
                    val parts = trimmed.split(":")
                    sessionTokenHex = parts.getOrNull(1)?.takeIf { it.matches(hex64Regex) }
                    oauthAccessToken = parts.getOrNull(2)?.takeIf { it.isNotBlank() }
                    cachedJwt = parts.getOrNull(3)?.takeIf { it.startsWith("eyJ") }
                }
                trimmed.startsWith("{") -> {
                    sessionTokenHex = Regex(""""sessionToken"\s*:\s*"([0-9a-fA-F]{64})"""")
                        .find(trimmed)?.groupValues?.get(1)
                    oauthAccessToken = Regex(""""access_token"\s*:\s*"([^"]+)"""")
                        .find(trimmed)?.groupValues?.get(1)?.takeIf { it.isNotBlank() }
                    cachedJwt = Regex(""""(?:proxypass|token)"\s*:\s*"(eyJ[^"]+)"""")
                        .find(trimmed)?.groupValues?.get(1)
                }
                trimmed.matches(hex64Regex) -> {
                    sessionTokenHex = trimmed
                }
                trimmed.startsWith("eyJ") && trimmed.count { it == '.' } == 2 -> {
                    cachedJwt = trimmed
                }
                else -> {
                    oauthAccessToken = trimmed
                }
            }
            return ParsedCredentialBundle(
                sessionTokenHex = sessionTokenHex,
                oauthAccessToken = oauthAccessToken,
                cachedJwt = cachedJwt
            )
        }

        internal fun isTransportLayerFailure(error: Throwable?): Boolean {
            if (error == null) return false
            if (Regex("""(?i)\bHTTP\s+\d{3}\b""").containsMatchIn(error.message.orEmpty())) return false
            return generateSequence(error) { it.cause }.any {
                it is java.io.IOException ||
                    it is java.net.SocketTimeoutException ||
                    it is java.net.ConnectException ||
                    it is java.net.UnknownHostException ||
                    it is javax.net.ssl.SSLException
            }
        }

        /**
         * Resolves a stored token (`sessionToken` 64-hex, `fxa:<sessionToken>:<oauthToken>`, OAuth `access_token`,
         * or Guardian ProxyPass JWT `eyJ...`) into a live, non-expired Guardian ProxyPass JWT through Aether's SOCKS5 proxy.
         */
        fun resolveLiveProxyPassJwt(
            rawTokenOrBundle: String,
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020,
            forceRefresh: Boolean = false,
            diagnosticSink: ((String) -> Unit)? = null,
            runningCheck: () -> Boolean = { true },
            clientSink: ((OkHttpClient) -> Unit)? = null
        ): String? {
            if (!runningCheck()) return null
            val bundle = parseCredentialBundle(rawTokenOrBundle)
            val currentSession = bundle.sessionTokenHex
            val currentOAuth = bundle.oauthAccessToken
            val cachedJwt = bundle.cachedJwt
            if (currentSession == null && currentOAuth == null && cachedJwt == null) return null

            var lastFailure: String? = null
            var lastError: Throwable? = null

            if (!forceRefresh && !cachedJwt.isNullOrBlank() && isJwtFresh(cachedJwt, 90)) {
                return cachedJwt
            }

            val client = buildClient(socksHost, socksPort, timeoutSec = 10)
            clientSink?.invoke(client)

            if (!currentOAuth.isNullOrBlank() && runningCheck()) {
                val jwt = runCatching {
                    requestGuardianProxyPass(client, currentOAuth, runningCheck = runningCheck)
                }.onFailure { err ->
                    lastError = err
                    lastFailure = summarizeProxyPassFailure("Guardian ProxyPass", err)
                    if (runningCheck() && !currentSession.isNullOrBlank() && !isTransportLayerFailure(err)) {
                        LogRepository.w(
                            "[FirefoxVpn] Saved OAuth token failed ($lastFailure); refreshing via sessionToken across FxA clients...",
                            "FirefoxVpn"
                        )
                    }
                }.getOrNull()
                if (!jwt.isNullOrBlank()) {
                    jwtClockPolicy.calibrateFromJwtIfDrifted(jwt)
                    return jwt
                }
            }

            if (!currentSession.isNullOrBlank() && runningCheck() && !isTransportLayerFailure(lastError)) {
                val (_, mintedJwt, mintErr) = mintOAuthAndProxyPassForSession(client, currentSession, runningCheck)
                if (!mintErr.isNullOrBlank()) {
                    lastFailure = mintErr
                }
                if (!mintedJwt.isNullOrBlank()) {
                    jwtClockPolicy.calibrateFromJwtIfDrifted(mintedJwt)
                    return mintedJwt
                }
            }

            if (!runningCheck()) return null

            val brieflyUsableCachedJwt = cachedJwt?.takeIf { isJwtFresh(it, 10) }
            if (brieflyUsableCachedJwt != null) return brieflyUsableCachedJwt

            val finalFailure = if (currentSession.isNullOrBlank() && lastFailure?.contains("HTTP 500") == true) {
                "$lastFailure (no FxA sessionToken stored; sign in again in Firefox VPN settings to refresh your session)"
            } else {
                lastFailure
            }
            val diagnostic = finalFailure ?: "Firefox Account credential bundle contains no usable session/OAuth credential"
            diagnosticSink?.invoke(diagnostic)
            LogRepository.e("[FirefoxVpn] ProxyPass acquisition failed: $diagnostic", "FirefoxVpn")
            return null
        }

        private data class SessionMintOutcome(
            val oauthToken: String?,
            val proxyPassJwt: String?,
            val failureDiagnostic: String?
        )

        private fun mintOAuthAndProxyPassForSession(
            client: OkHttpClient,
            sessionTokenHex: String,
            runningCheck: () -> Boolean = { true }
        ): SessionMintOutcome {
            var firstOAuth: String? = null
            var lastDiag: String? = null
            for (clientId in FXA_CLIENT_IDS) {
                if (!runningCheck()) {
                    return SessionMintOutcome(oauthToken = firstOAuth, proxyPassJwt = null, failureDiagnostic = "Cancelled by user")
                }
                val oauthResult = runCatching {
                    exchangeSessionTokenForOAuth(client, sessionTokenHex, listOf(clientId), runningCheck)
                }
                val oauth = oauthResult.getOrNull()
                if (oauth.isNullOrBlank()) {
                    val err = oauthResult.exceptionOrNull()
                    if (err != null) {
                        lastDiag = summarizeProxyPassFailure("Firefox Account OAuth", err)
                        if (!runningCheck() || isTransportLayerFailure(err)) {
                            return SessionMintOutcome(oauthToken = firstOAuth, proxyPassJwt = null, failureDiagnostic = lastDiag)
                        }
                    }
                    continue
                }
                if (firstOAuth == null) firstOAuth = oauth
                if (!runningCheck()) {
                    return SessionMintOutcome(oauthToken = firstOAuth, proxyPassJwt = null, failureDiagnostic = "Cancelled by user")
                }
                val jwtResult = runCatching {
                    requestGuardianProxyPass(client, oauth, runningCheck = runningCheck)
                }
                val jwt = jwtResult.getOrNull()
                if (!jwt.isNullOrBlank()) {
                    return SessionMintOutcome(oauthToken = oauth, proxyPassJwt = jwt, failureDiagnostic = null)
                }
                val jwtErr = jwtResult.exceptionOrNull()
                if (jwtErr != null) {
                    lastDiag = summarizeProxyPassFailure("Guardian ProxyPass", jwtErr)
                    if (!runningCheck() || isTransportLayerFailure(jwtErr)) {
                        return SessionMintOutcome(oauthToken = firstOAuth, proxyPassJwt = null, failureDiagnostic = lastDiag)
                    }
                }
            }
            return SessionMintOutcome(oauthToken = firstOAuth, proxyPassJwt = null, failureDiagnostic = lastDiag)
        }

        internal fun summarizeProxyPassFailure(stage: String, error: Throwable): String {
            val status = Regex("""(?i)\bHTTP\s+(\d{3})\b""")
                .find(error.message.orEmpty())?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (status != null) {
                if (stage == "Guardian ProxyPass") return describeGuardianHttpFailure(status)
                val summary = when (status) {
                    401, 403 -> "rejected the saved Firefox Account session (HTTP $status)"
                    429 -> "was rate limited (HTTP 429)"
                    in 500..599 -> "service error (HTTP $status)"
                    else -> "request failed (HTTP $status)"
                }
                return "$stage $summary"
            }
            val cause = generateSequence(error) { it.cause }.firstOrNull {
                it is java.net.SocketTimeoutException || it is java.net.UnknownHostException ||
                    it is java.net.ConnectException || it is javax.net.ssl.SSLException || it is java.io.IOException
            } ?: error
            val detailSuffix = cause.message
                ?.takeIf { it.isNotBlank() && !it.contains("Bearer ", ignoreCase = true) && !it.contains("eyJ") }
                ?.trim()
                ?.take(72)
                ?.let { " ($it)" }
                .orEmpty()
            val reason = when {
                cause is java.net.SocketTimeoutException -> "timed out"
                cause is java.net.UnknownHostException -> "DNS lookup failed"
                cause is java.net.ConnectException -> "connection could not be established"
                cause is javax.net.ssl.SSLException && isCertificateVerificationFailure(cause) ->
                    "TLS certificate/handshake verification failed$detailSuffix"
                cause is javax.net.ssl.SSLException ->
                    "TLS handshake interrupted$detailSuffix"
                cause is java.io.IOException -> "network I/O failed$detailSuffix"
                else -> "request failed (" + cause.javaClass.simpleName + ")"
            }
            return "$stage $reason"
        }

        internal fun describeGuardianHttpFailure(status: Int): String = when (status) {
            401, 403 -> "Guardian ProxyPass rejected the OAuth credential or account entitlement (HTTP $status)"
            429 -> "Guardian ProxyPass rate-limited the request (HTTP 429)"
            in 500..599 -> "Guardian ProxyPass service error (HTTP $status)"
            in 200..299 -> "Guardian ProxyPass returned HTTP $status without a usable token"
            else -> "Guardian ProxyPass request was rejected (HTTP $status)"
        }

        private val jwtClockPolicy = FirefoxJwtClockPolicy()

        /**
         * Called by FirefoxVpnDialog after WebView login or token paste.
         * Preserves the persistent 64-hex `sessionToken` (as `fxa:<sessionToken>:<oauth>:<jwt>` or `<sessionToken>`)
         * so that connecting later (or after the 10-minute ProxyPass JWT expires) always mints a fresh ProxyPass JWT
         * through Aether's Layer-1 tunnel!
         */
        suspend fun exchangeSessionOrOAuthForProxyPass(
            rawTokenOrJson: String,
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020
        ): Result<String> = withContext(Dispatchers.IO) {
            runCatching {
                val trimmed = rawTokenOrJson.trim()
                require(trimmed.isNotEmpty()) { "Extracted Firefox token is empty" }

                val bundle = parseCredentialBundle(rawTokenOrJson)
                val sessHex = bundle.sessionTokenHex
                var oauthTok = bundle.oauthAccessToken
                if (sessHex == null && oauthTok == null && !bundle.cachedJwt.isNullOrBlank()) {
                    return@runCatching bundle.cachedJwt
                }
                // Desktop browser sign-in can happen before Aether Layer-1 is connected.
                // In that case preserve the long-lived FxA session token now; the live
                // ProxyPass JWT will be minted through the verified Layer-1 SOCKS port
                // when Firefox VPN is actually started.
                val socksReady = runCatching {
                    Socket().use { probe ->
                        probe.connect(InetSocketAddress(socksHost, socksPort), 350)
                        true
                    }
                }.getOrDefault(false)
                if (!socksReady) {
                    if (!sessHex.isNullOrBlank()) return@runCatching "fxa:$sessHex"
                    if (!oauthTok.isNullOrBlank()) return@runCatching oauthTok
                    if (!bundle.cachedJwt.isNullOrBlank()) return@runCatching bundle.cachedJwt
                }

                val client = buildClient(socksHost, socksPort, timeoutSec = 15)
                var proxyPassJwt: String? = null
                if (!oauthTok.isNullOrBlank()) {
                    proxyPassJwt = runCatching { requestGuardianProxyPass(client, oauthTok) }.getOrNull()
                }
                if (proxyPassJwt.isNullOrBlank() && !sessHex.isNullOrBlank()) {
                    val outcome = mintOAuthAndProxyPassForSession(client, sessHex)
                    if (!outcome.oauthToken.isNullOrBlank()) {
                        oauthTok = outcome.oauthToken
                    }
                    proxyPassJwt = outcome.proxyPassJwt
                }

                // Always preserve sessionTokenHex if available so FirefoxVpnExitTunnel.start() can mint/renew
                // 10-minute Guardian ProxyPass JWTs through Aether Layer-1 on every Connect!
                when {
                    !sessHex.isNullOrBlank() && !proxyPassJwt.isNullOrBlank() ->
                        "fxa:$sessHex:${oauthTok.orEmpty()}:$proxyPassJwt"
                    !sessHex.isNullOrBlank() && !oauthTok.isNullOrBlank() ->
                        "fxa:$sessHex:$oauthTok"
                    !sessHex.isNullOrBlank() ->
                        sessHex
                    !proxyPassJwt.isNullOrBlank() ->
                        proxyPassJwt
                    !oauthTok.isNullOrBlank() ->
                        oauthTok
                    else ->
                        throw IllegalStateException("Could not extract valid sessionToken or ProxyPass from Firefox login")
                }
            }
        }

        suspend fun verifySessionEmailCodeAndFetchToken(
            sessionTokenHex: String,
            code: String,
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020
        ): Result<String> = withContext(Dispatchers.IO) {
            runCatching {
                val cleanCode = code.trim()
                require(cleanCode.length >= 4) { "Please enter the verification code sent to your email." }

                val client = buildClient(socksHost, socksPort, timeoutSec = 20)
                val mediaJson = "application/json; charset=utf-8".toMediaType()
                val verifyPayload = """{"code":"$cleanCode"}"""

                val hawkHeader = buildHawkHeader(
                    method = "POST",
                    host = "api.accounts.firefox.com",
                    port = 443,
                    path = "/v1/session/verify_code",
                    sessionTokenHex = sessionTokenHex,
                    body = verifyPayload
                )
                val verifyReq = Request.Builder()
                    .url("$FXA_API_BASE/session/verify_code")
                    .header("Authorization", hawkHeader)
                    .header("User-Agent", FIREFOX_DESKTOP_UA)
                    .post(verifyPayload.toRequestBody(mediaJson))
                    .build()

                client.newCall(verifyReq).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        val bodyStr = resp.body?.string().orEmpty()
                        val msg = runCatching {
                            jsonParser.parseToJsonElement(bodyStr).jsonObject["message"]?.jsonPrimitive?.content
                        }.getOrNull() ?: "HTTP ${resp.code}"
                        throw IllegalStateException("Verification code rejected: $msg")
                    }
                }

                val mint = mintOAuthAndProxyPassForSession(client, sessionTokenHex)
                val oauthToken = mint.oauthToken
                val proxyPass = mint.proxyPassJwt
                when {
                    !proxyPass.isNullOrBlank() -> "fxa:$sessionTokenHex:${oauthToken.orEmpty()}:$proxyPass"
                    !oauthToken.isNullOrBlank() -> "fxa:$sessionTokenHex:$oauthToken"
                    else -> sessionTokenHex
                }
            }
        }

        suspend fun signInWithFirefoxAccount(
            email: String,
            password: String,
            unblockCode: String = "",
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020
        ): Result<String> = withContext(Dispatchers.IO) {
            runCatching {
                val cleanEmail = email.trim().lowercase()
                val cleanPass = password
                require(cleanEmail.contains("@") && cleanPass.isNotBlank()) { "Please enter a valid Firefox Account email and password." }

                val client = buildClient(socksHost, socksPort, timeoutSec = 20)
                val mediaJson = "application/json; charset=utf-8".toMediaType()

                val authPw = deriveFxaAuthPw(cleanEmail, cleanPass)
                val unblockField = if (unblockCode.isNotBlank()) ""","unblockCode":"${unblockCode.trim()}"""" else ""
                val loginPayload = """{"email":"$cleanEmail","authPW":"$authPw","reason":"signin","verificationMethod":"email-2fa"$unblockField}"""

                var sessionTokenHex: String? = null
                var isVerified = true
                var lastLoginErr = "Login failed"

                for (base in listOf(FXA_OAUTH_BASE, FXA_API_BASE)) {
                    for (attempt in 1..2) {
                        val cookieHdr = getFastlyCookieHeader(base)
                        val reqBuilder = Request.Builder()
                            .url("$base/account/login?keys=true")
                            .header("User-Agent", FIREFOX_DESKTOP_UA)
                            .header("Accept", "application/json")
                            .header("Accept-Language", "en-US,en;q=0.5")
                            .header("Origin", "https://accounts.firefox.com")
                            .header("Referer", "https://accounts.firefox.com/")
                        if (cookieHdr.isNotBlank()) {
                            reqBuilder.header("Cookie", cookieHdr)
                        }
                        val loginReq = reqBuilder.post(loginPayload.toRequestBody(mediaJson)).build()

                        var got406 = false
                        val ok = runCatching {
                            client.newCall(loginReq).execute().use { resp ->
                                captureFastlyCookies(resp.headers("Set-Cookie"))
                                val bodyStr = resp.body?.string().orEmpty()
                                if (resp.code == 406 && attempt == 1) {
                                    got406 = true
                                    false
                                } else if (resp.isSuccessful) {
                                    val obj = jsonParser.parseToJsonElement(bodyStr).jsonObject
                                    sessionTokenHex = obj["sessionToken"]?.jsonPrimitive?.content
                                    isVerified = obj["verified"]?.jsonPrimitive?.booleanOrNull ?: true
                                    !sessionTokenHex.isNullOrBlank()
                                } else {
                                    val errObj = runCatching { jsonParser.parseToJsonElement(bodyStr).jsonObject }.getOrNull()
                                    val errno = errObj?.get("errno")?.jsonPrimitive?.intOrNull
                                    val msg = errObj?.get("message")?.jsonPrimitive?.content ?: "HTTP ${resp.code}"
                                    lastLoginErr = "$msg (errno=${errno ?: resp.code})"
                                    false
                                }
                            }
                        }.getOrDefault(false)
                        if (ok) break
                        if (got406) {
                            LogRepository.w("[FirefoxVpn] Fastly HTTP 406 challenge on $base; running automatic PoW/clientmetrics solver...", "FirefoxVpn")
                            solveFastlyChallenge(client, base)
                            continue
                        }
                        break
                    }
                    if (!sessionTokenHex.isNullOrBlank()) break
                }

                val sess = sessionTokenHex
                    ?: throw IllegalStateException("FxA sign-in failed: $lastLoginErr (Recommended: use In-App WebView Login)")

                if (!isVerified) {
                    throw FxaVerificationRequiredException(
                        sessionTokenHex = sess,
                        message = "Firefox sent a 6-digit verification code to your email ($cleanEmail). Enter it below to complete sign-in."
                    )
                }

                val mint = mintOAuthAndProxyPassForSession(client, sess)
                val oauthToken = mint.oauthToken
                val proxyPass = mint.proxyPassJwt
                when {
                    !proxyPass.isNullOrBlank() -> "fxa:$sess:${oauthToken.orEmpty()}:$proxyPass"
                    !oauthToken.isNullOrBlank() -> "fxa:$sess:$oauthToken"
                    else -> sess
                }
            }
        }

        /**
         * Exchanges a 64-hex `sessionToken` for a VPN-scoped OAuth `access_token` using:
         *  1. PKCE Authorization Code Grant (`POST /v1/oauth/authorization` -> `POST /v1/token` / `/v1/oauth/token`)
         *     across both `oauth.accounts.firefox.com` and `api.accounts.firefox.com` with Hawk + payload hash.
         *  2. Direct Hawk-signed `POST /v1/oauth/token` fallback on `oauth.accounts.firefox.com` and `api.accounts.firefox.com`.
         */
        private fun exchangeSessionTokenForOAuth(
            client: OkHttpClient,
            sessionTokenHex: String,
            clientIds: List<String> = FXA_CLIENT_IDS,
            runningCheck: () -> Boolean = { true }
        ): String {
            val mediaJson = "application/json; charset=utf-8".toMediaType()
            var lastErr = "OAuth exchange failed"
            var consecutiveTransportDrops = 0
            val hosts = listOf(
                "oauth.accounts.firefox.com" to FXA_OAUTH_BASE,
                "api.accounts.firefox.com" to FXA_API_BASE
            )

            // Flow A: PKCE Authorization Code Grant
            for (clientId in clientIds) {
                if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                val verifierBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val codeVerifier = FirefoxBase64.encodeUrlNoPadding(verifierBytes)
                val challengeBytes = MessageDigest.getInstance("SHA-256").digest(codeVerifier.toByteArray(Charsets.UTF_8))
                val codeChallenge = FirefoxBase64.encodeUrlNoPadding(challengeBytes)
                val state = UUID.randomUUID().toString().replace("-", "")

                val authPayload = """{"client_id":"$clientId","scope":"$FXA_SCOPE_VPN","state":"$state","response_type":"code","access_type":"offline","code_challenge":"$codeChallenge","code_challenge_method":"S256"}"""

                for ((hostName, baseUrl) in hosts) {
                    if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                    var serverTimeSec: Long? = null
                    var code: String? = null
                    for (clockAttempt in 1..2) {
                        if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                        val hawkHeader = buildHawkHeader(
                            method = "POST",
                            host = hostName,
                            port = 443,
                            path = "/v1/oauth/authorization",
                            sessionTokenHex = sessionTokenHex,
                            body = authPayload,
                            tsOverrideSec = serverTimeSec
                        )
                        val authReq = Request.Builder()
                            .url("$baseUrl/oauth/authorization")
                            .header("Authorization", hawkHeader)
                            .header("User-Agent", FIREFOX_DESKTOP_UA)
                            .post(authPayload.toRequestBody(mediaJson))
                            .build()

                        var retryWithServerTime = false
                        val callRes = runCatching {
                            client.newCall(authReq).execute().use { resp ->
                                consecutiveTransportDrops = 0
                                val bodyStr = resp.body?.string().orEmpty()
                                if (resp.isSuccessful) {
                                    jsonParser.parseToJsonElement(bodyStr).jsonObject["code"]?.jsonPrimitive?.content
                                } else {
                                    val errObj = runCatching { jsonParser.parseToJsonElement(bodyStr).jsonObject }.getOrNull()
                                    val errno = errObj?.get("errno")?.jsonPrimitive?.intOrNull
                                    val sTime = errObj?.get("serverTime")?.jsonPrimitive?.content?.toLongOrNull()
                                    if (errno == 111 && sTime != null && clockAttempt == 1) {
                                        serverTimeSec = sTime
                                        retryWithServerTime = true
                                    }
                                    lastErr = "auth HTTP ${resp.code}: $bodyStr"
                                    null
                                }
                            }
                        }
                        callRes.exceptionOrNull()?.let { err ->
                            lastErr = summarizeProxyPassFailure("Firefox Account OAuth", err)
                            if (isTransportLayerFailure(err)) {
                                consecutiveTransportDrops++
                                val socksReject = err.message.orEmpty().contains("SOCKS5", ignoreCase = true)
                                if (socksReject || consecutiveTransportDrops >= hosts.size) {
                                    throw IllegalStateException("FxA OAuth exchange aborted ($lastErr)", err)
                                }
                            }
                        }
                        code = callRes.getOrNull()
                        if (!retryWithServerTime) break
                    }

                    if (!code.isNullOrBlank()) {
                        val redeemPayload = """{"client_id":"$clientId","grant_type":"authorization_code","code":"$code","code_verifier":"$codeVerifier"}"""
                        val redeemUrls = listOf(
                            "$FXA_OAUTH_BASE/token",
                            "$FXA_OAUTH_BASE/oauth/token",
                            "$FXA_API_BASE/oauth/token",
                            "$FXA_API_BASE/token"
                        )
                        for (rUrl in redeemUrls) {
                            if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                            val rReq = Request.Builder()
                                .url(rUrl)
                                .header("User-Agent", FIREFOX_DESKTOP_UA)
                                .post(redeemPayload.toRequestBody(mediaJson))
                                .build()
                            val accessToken = runCatching {
                                client.newCall(rReq).execute().use { resp ->
                                    val bodyStr = resp.body?.string().orEmpty()
                                    if (resp.isSuccessful) {
                                        jsonParser.parseToJsonElement(bodyStr).jsonObject["access_token"]?.jsonPrimitive?.content
                                    } else null
                                }
                            }.getOrNull()
                            if (!accessToken.isNullOrBlank()) return accessToken
                        }
                    }
                }
            }

            // Flow B: Direct Hawk-signed POST /v1/oauth/token with payload hash + FxA errno=111 serverTime retry
            for (clientId in clientIds) {
                if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                val payloads = listOf(
                    """{"client_id":"$clientId","grant_type":"fxa-credentials","scope":"$FXA_SCOPE_VPN","access_type":"offline","ttl":3600}""",
                    """{"client_id":"$clientId","scope":"$FXA_SCOPE_VPN","ttl":3600}"""
                )
                for ((hostName, baseUrl) in hosts) {
                    if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                    for (oauthPayload in payloads) {
                        if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                        var serverTimeSec: Long? = null
                        var token: String? = null
                        for (clockAttempt in 1..2) {
                            if (!runningCheck()) throw IllegalStateException("FxA OAuth exchange cancelled")
                            val hawkHeader = buildHawkHeader(
                                method = "POST",
                                host = hostName,
                                port = 443,
                                path = "/v1/oauth/token",
                                sessionTokenHex = sessionTokenHex,
                                body = oauthPayload,
                                tsOverrideSec = serverTimeSec
                            )
                            val oauthReq = Request.Builder()
                                .url("$baseUrl/oauth/token")
                                .header("Authorization", hawkHeader)
                                .header("User-Agent", FIREFOX_DESKTOP_UA)
                                .post(oauthPayload.toRequestBody(mediaJson))
                                .build()

                            var retryWithServerTime = false
                            val callRes = runCatching {
                                client.newCall(oauthReq).execute().use { resp ->
                                    consecutiveTransportDrops = 0
                                    val bodyStr = resp.body?.string().orEmpty()
                                    if (resp.isSuccessful) {
                                        jsonParser.parseToJsonElement(bodyStr).jsonObject["access_token"]?.jsonPrimitive?.content
                                    } else {
                                        val errObj = runCatching { jsonParser.parseToJsonElement(bodyStr).jsonObject }.getOrNull()
                                        val errno = errObj?.get("errno")?.jsonPrimitive?.intOrNull
                                        val sTime = errObj?.get("serverTime")?.jsonPrimitive?.content?.toLongOrNull()
                                        if (errno == 111 && sTime != null && clockAttempt == 1) {
                                            serverTimeSec = sTime
                                            retryWithServerTime = true
                                        }
                                        lastErr = "HTTP ${resp.code}${errno?.let { " (errno=$it)" }.orEmpty()}"
                                        null
                                    }
                                }
                            }
                            callRes.exceptionOrNull()?.let { err ->
                                lastErr = summarizeProxyPassFailure("Firefox Account OAuth", err)
                                if (isTransportLayerFailure(err)) {
                                    consecutiveTransportDrops++
                                    val socksReject = err.message.orEmpty().contains("SOCKS5", ignoreCase = true)
                                    if (socksReject || consecutiveTransportDrops >= hosts.size) {
                                        throw IllegalStateException("FxA OAuth exchange aborted ($lastErr)", err)
                                    }
                                }
                            }
                            token = callRes.getOrNull()
                            if (!retryWithServerTime) break
                        }

                        if (!token.isNullOrBlank()) return token
                    }
                }
            }

            throw IllegalStateException("FxA OAuth token exchange failed ($lastErr)")
        }

        /**
         * Mozilla IP Protection retries transient Guardian 5xx responses after 500ms.
         * Keep retries bounded; authentication, quota, and certificate failures are not retried.
         */
        internal fun parseGuardianQuotaHeaders(
            limitHeader: String?,
            remainingHeader: String?,
            resetHeader: String?,
            httpStatus: Int
        ): FirefoxAccountUsage? {
            if (httpStatus !in 200..299 && httpStatus != 429) return null
            val limit = limitHeader?.trim()?.toLongOrNull()?.takeIf { it >= 0L }
            val remaining = remainingHeader?.trim()?.toLongOrNull()?.takeIf { it >= 0L }
            val reset = resetHeader?.trim()?.takeIf { it.isNotEmpty() }
            val exhausted = httpStatus == 429 || remaining == 0L
            if (limit == null && remaining == null && reset == null && !exhausted) return null
            return FirefoxAccountUsage(
                quotaLimitBytes = limit,
                quotaRemainingBytes = remaining,
                quotaResetAt = reset,
                subscribed = null,
                maxBytes = null,
                limitedBandwidth = null,
                quotaExhausted = exhausted,
                fetchedAtEpochMs = 0L
            )
        }

        private data class GuardianAccountStatus(
            val subscribed: Boolean?,
            val maxBytes: Long?,
            val limitedBandwidth: Boolean?
        )

        private fun requestGuardianAccountStatus(
            client: OkHttpClient,
            fxaAccessToken: String
        ): GuardianAccountStatus? {
            val request = Request.Builder()
                .url("$GUARDIAN_API_BASE/api/v1/fpn/status")
                .header("Authorization", "Bearer $fxaAccessToken")
                .header("User-Agent", MOZILLA_VPN_UA)
                .header("Accept", "application/json")
                .get()
                .build()
            return client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use null
                val body = response.body?.string().orEmpty()
                if (body.isBlank()) return@use null
                val json = runCatching { jsonParser.parseToJsonElement(body).jsonObject }.getOrNull()
                    ?: return@use null
                GuardianAccountStatus(
                    subscribed = json["subscribed"]?.jsonPrimitive?.booleanOrNull,
                    maxBytes = json["maxBytes"]?.jsonPrimitive?.content?.toLongOrNull(),
                    limitedBandwidth = json["limited_bandwidth"]?.jsonPrimitive?.booleanOrNull
                )
            }
        }

        suspend fun fetchAccountUsage(
            rawTokenOrBundle: String,
            socksHost: String = "127.0.0.1",
            socksPort: Int = 2020
        ): Result<FirefoxAccountUsage> = withContext(Dispatchers.IO) {
            runCatching {
                val trimmed = rawTokenOrBundle.trim()
                require(trimmed.isNotEmpty()) { "Firefox Account credential is empty" }

                val bundle = parseCredentialBundle(rawTokenOrBundle)
                if (bundle.sessionTokenHex == null && bundle.oauthAccessToken == null && !bundle.cachedJwt.isNullOrBlank()) {
                    throw IllegalArgumentException(
                        "This saved value contains only a short-lived Guardian ProxyPass. Sign in again to refresh the Firefox Account session before checking allowance."
                    )
                }
                val sess = bundle.sessionTokenHex
                var oauthAccessToken = bundle.oauthAccessToken
                val client = buildClient(socksHost, socksPort, timeoutSec = 15)
                if (oauthAccessToken.isNullOrBlank() && !sess.isNullOrBlank()) {
                    oauthAccessToken = exchangeSessionTokenForOAuth(client, sess)
                }
                val oauth = oauthAccessToken?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException(
                        "The saved Firefox credential does not contain an OAuth account session. Sign in with Firefox WebView or email/password again."
                    )

                var quotaSnapshot: FirefoxAccountUsage? = null
                var activeOAuth = oauth
                var tokenFailure = runCatching {
                    requestGuardianProxyPass(client, activeOAuth, quotaSink = { quotaSnapshot = it })
                }.exceptionOrNull()
                if (tokenFailure != null && !sess.isNullOrBlank()) {
                    val retryOutcome = mintOAuthAndProxyPassForSession(client, sess)
                    if (!retryOutcome.oauthToken.isNullOrBlank() && !retryOutcome.proxyPassJwt.isNullOrBlank()) {
                        activeOAuth = retryOutcome.oauthToken
                        tokenFailure = runCatching {
                            requestGuardianProxyPass(client, activeOAuth, quotaSink = { quotaSnapshot = it })
                        }.exceptionOrNull()
                    }
                }
                val accountStatus = runCatching {
                    requestGuardianAccountStatus(client, activeOAuth)
                }.getOrNull()

                if (quotaSnapshot == null && accountStatus == null) {
                    throw tokenFailure ?: IllegalStateException("Guardian did not return account allowance information")
                }

                FirefoxAccountUsage(
                    quotaLimitBytes = quotaSnapshot?.quotaLimitBytes,
                    quotaRemainingBytes = quotaSnapshot?.quotaRemainingBytes,
                    quotaResetAt = quotaSnapshot?.quotaResetAt,
                    subscribed = accountStatus?.subscribed,
                    maxBytes = accountStatus?.maxBytes,
                    limitedBandwidth = accountStatus?.limitedBandwidth,
                    quotaExhausted = quotaSnapshot?.quotaExhausted == true,
                    fetchedAtEpochMs = System.currentTimeMillis()
                )
            }
        }

        internal fun parseRetryAfterMs(headerValue: String?, nowMs: Long = System.currentTimeMillis()): Long? {
            val raw = headerValue?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            raw.toLongOrNull()?.let { seconds ->
                return (seconds.coerceAtLeast(0L) * 1000L)
            }
            val formats = arrayOf(
                "EEE, dd MMM yyyy HH:mm:ss zzz",
                "EEEE, dd-MMM-yy HH:mm:ss zzz",
                "EEE MMM d HH:mm:ss yyyy"
            )
            for (pattern in formats) {
                val parsed = runCatching {
                    val sdf = java.text.SimpleDateFormat(pattern, java.util.Locale.US).apply {
                        timeZone = java.util.TimeZone.getTimeZone("GMT")
                    }
                    sdf.parse(raw)?.time
                }.getOrNull()
                if (parsed != null) {
                    return (parsed - nowMs).coerceAtLeast(0L)
                }
            }
            return null
        }

        internal fun guardianRetryDelayMs(
            status: Int,
            attempt: Int,
            retryAfterHeader: String? = null,
            nowMs: Long = System.currentTimeMillis()
        ): Long? {
            if (attempt !in 1 until 3) return null
            val retryAfterMs = parseRetryAfterMs(retryAfterHeader, nowMs)
            return when {
                status == 429 -> {
                    if (retryAfterMs != null && retryAfterMs <= 5_000L) {
                        retryAfterMs.coerceIn(100L, 5_000L)
                    } else {
                        null
                    }
                }
                status in 500..599 -> {
                    (retryAfterMs ?: 500L).coerceIn(100L, 5_000L)
                }
                else -> null
            }
        }

        internal fun shouldRetryGuardianTransportFailure(error: Throwable?, attempt: Int): Boolean {
            if (attempt !in 1 until 3 || error == null) return false
            if (isCertificateVerificationFailure(error)) return false
            val causes = generateSequence(error) { it.cause }.toList()
            return causes.any { it is java.io.IOException }
        }

        private fun waitForGuardianRetry(delayMs: Long, runningCheck: () -> Boolean = { true }) {
            val deadline = System.currentTimeMillis() + delayMs.coerceIn(1L, 5_000L)
            try {
                while (runningCheck()) {
                    val left = deadline - System.currentTimeMillis()
                    if (left <= 0L) break
                    Thread.sleep(minOf(left, 100L))
                }
                if (!runningCheck()) {
                    throw IllegalStateException("Guardian ProxyPass retry cancelled")
                }
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw IllegalStateException("Guardian ProxyPass retry interrupted", interrupted)
            }
        }

        /**
         * Mints the 10-minute Guardian ProxyPass JWT from `GET https://vpn.mozilla.org/api/v1/fpn/token`
         * using Mozilla's documented client User-Agent `MozillaVPN/2.35.0 (sys:linux; iap:true)` and
         * auto-activating via `POST https://vpn.mozilla.org/api/v1/fpn/activate` on HTTP 401/403.
         */
        private fun requestGuardianProxyPass(
            client: OkHttpClient,
            fxaAccessToken: String,
            quotaSink: ((FirefoxAccountUsage) -> Unit)? = null,
            runningCheck: () -> Boolean = { true }
        ): String {
            val mediaJson = "application/json; charset=utf-8".toMediaType()
            val tokenUrl = "$GUARDIAN_API_BASE/api/v1/fpn/token"
            val activateUrl = "$GUARDIAN_API_BASE/api/v1/fpn/activate"

            var lastStatus = -1
            var lastRetryAfterHeader: String? = null
            var activationStatus: Int? = null
            var activationAttempted = false
            var lastTransportFailure: Throwable? = null

            for (attempt in 1..3) {
                if (!runningCheck()) throw IllegalStateException("Guardian ProxyPass request cancelled")
                lastStatus = -1
                lastRetryAfterHeader = null
                lastTransportFailure = null
                val req = Request.Builder()
                    .url(tokenUrl)
                    .header("Authorization", "Bearer $fxaAccessToken")
                    .header("User-Agent", MOZILLA_VPN_UA)
                    .header("Accept", "application/json")
                    .get()
                    .build()

                val jwt = runCatching {
                    client.newCall(req).execute().use { resp ->
                        jwtClockPolicy.calibrateFromHttpDate(resp.header("Date"))
                        lastStatus = resp.code
                        lastRetryAfterHeader = resp.header("Retry-After")
                        parseGuardianQuotaHeaders(
                            limitHeader = resp.header("X-Quota-Limit"),
                            remainingHeader = resp.header("X-Quota-Remaining"),
                            resetHeader = resp.header("X-Quota-Reset"),
                            httpStatus = resp.code
                        )?.let { quotaSink?.invoke(it) }
                        val responseBody = resp.body?.string().orEmpty()
                        if (resp.isSuccessful) {
                            val obj = jsonParser.parseToJsonElement(responseBody).jsonObject
                            obj["token"]?.jsonPrimitive?.content
                                ?: obj["proxypass"]?.jsonPrimitive?.content
                                ?: obj["proxy_pass"]?.jsonPrimitive?.content
                        } else {
                            val errSummary = runCatching {
                                val errObj = jsonParser.parseToJsonElement(responseBody).jsonObject
                                listOfNotNull(
                                    errObj["errno"]?.jsonPrimitive?.content?.let { "errno=$it" },
                                    errObj["code"]?.jsonPrimitive?.content?.let { "code=$it" },
                                    errObj["error"]?.jsonPrimitive?.content?.take(48)?.let { "error=$it" }
                                ).joinToString(", ")
                            }.getOrNull().orEmpty()
                            if (errSummary.isNotBlank()) {
                                LogRepository.w("[FirefoxVpn] Guardian HTTP ${resp.code} detail ($errSummary)", "FirefoxVpn")
                            }
                            null
                        }
                    }
                }.onFailure { lastTransportFailure = it }.getOrNull()

                if (!jwt.isNullOrBlank()) {
                    jwtClockPolicy.calibrateFromJwtIfDrifted(jwt)
                    return jwt
                }

                if ((lastStatus == 401 || lastStatus == 403) && attempt == 1 && !activationAttempted) {
                    activationAttempted = true
                    LogRepository.i("[FirefoxVpn] Guardian returned HTTP $lastStatus; attempting entitlement activation...", "FirefoxVpn")
                    val actReq = Request.Builder()
                        .url(activateUrl)
                        .header("Authorization", "Bearer $fxaAccessToken")
                        .header("User-Agent", MOZILLA_VPN_UA)
                        .header("Accept", "application/json")
                        .post("{}".toRequestBody(mediaJson))
                        .build()
                    val activation = runCatching {
                        client.newCall(actReq).execute().use { it.code }
                    }.onFailure { lastTransportFailure = it }.getOrNull()
                    activationStatus = activation
                    continue
                }

                val retryDelayMs = guardianRetryDelayMs(lastStatus, attempt, lastRetryAfterHeader)
                    ?: if (lastStatus == -1 && shouldRetryGuardianTransportFailure(lastTransportFailure, attempt)) 500L else null
                if (retryDelayMs != null) {
                    val reason = when {
                        lastStatus == 429 -> "HTTP 429 rate-limit"
                        lastStatus in 500..599 -> "HTTP $lastStatus"
                        else -> "temporary network error"
                    }
                    LogRepository.w(
                        "[FirefoxVpn] Guardian ProxyPass $reason; retrying (${attempt + 1}/3) after ${retryDelayMs}ms",
                        "FirefoxVpn"
                    )
                    waitForGuardianRetry(retryDelayMs, runningCheck)
                    continue
                }
                break
            }

            if (lastStatus in 100..599) {
                val baseFailure = describeGuardianHttpFailure(lastStatus)
                val retrySuffix = if (lastStatus == 429) {
                    parseRetryAfterMs(lastRetryAfterHeader)?.let { ms -> " (retry after ${(ms / 1000L).coerceAtLeast(1L)}s)" }.orEmpty()
                } else ""
                val activationDetail = activationStatus?.let { "; entitlement activation returned HTTP $it" }.orEmpty()
                throw IllegalStateException(baseFailure + retrySuffix + activationDetail, lastTransportFailure)
            }
            val safeFailure = lastTransportFailure?.let {
                summarizeProxyPassFailure("Guardian ProxyPass", it)
            } ?: "Guardian ProxyPass request failed before an HTTP response was received"
            throw IllegalStateException(safeFailure, lastTransportFailure)
        }
        private fun buildClient(socksHost: String, socksPort: Int, timeoutSec: Long): OkHttpClient {
            val builder = io.github.immaghzbad.aetherst.shared.core.NetworkClient.instance.newBuilder()
                .followRedirects(true)
                .followSslRedirects(true)
                .retryOnConnectionFailure(true)
                .connectionPool(okhttp3.ConnectionPool(2, 15, TimeUnit.SECONDS))
                .connectTimeout(timeoutSec, TimeUnit.SECONDS)
                .readTimeout(timeoutSec, TimeUnit.SECONDS)
                .writeTimeout(timeoutSec, TimeUnit.SECONDS)

            runCatching {
                val platformTm = createFirefoxPlatformTrustManager()
                val sslCtx = javax.net.ssl.SSLContext.getInstance("TLS")
                sslCtx.init(null, arrayOf<javax.net.ssl.TrustManager>(platformTm), SecureRandom())
                builder.sslSocketFactory(sslCtx.socketFactory, platformTm)
            }

            val socksListening = runCatching {
                Socket().use { it.connect(InetSocketAddress(socksHost, socksPort), 300); true }
            }.getOrDefault(false)

            if (socksListening && socksPort > 0) {
                Socks5RemoteDnsClient.applyToBuilder(builder, socksHost, socksPort, timeoutSec * 1000L)
            }
            return builder.build()
        }

        private fun deriveFxaAuthPw(email: String, password: String): String {
            // Official FxA quickStretchPW salt includes "PW"
            val salt = "identity.mozilla.com/picl/v1/quickStretchPW:$email".toByteArray(Charsets.UTF_8)
            val spec = PBEKeySpec(password.toCharArray(), salt, 1000, 256)
            val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val quickStretched = skf.generateSecret(spec).encoded

            val info = "identity.mozilla.com/picl/v1/authPW".toByteArray(Charsets.UTF_8)
            val prk = hmacSha256(ByteArray(32), quickStretched)
            val okm = hmacSha256(prk, info + byteArrayOf(0x01))
            return okm.joinToString("") { "%02x".format(it) }
        }

        private fun buildHawkHeader(
            method: String,
            host: String,
            port: Int,
            path: String,
            sessionTokenHex: String,
            contentType: String = "application/json",
            body: String? = null,
            tsOverrideSec: Long? = null
        ): String {
            val tokenBytes = sessionTokenHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val prk = hmacSha256(ByteArray(32), tokenBytes)
            val info = "identity.mozilla.com/picl/v1/sessionToken".toByteArray(Charsets.UTF_8)
            val t1 = hmacSha256(prk, info + byteArrayOf(0x01))
            val t2 = hmacSha256(prk, t1 + info + byteArrayOf(0x02))
            val derived = t1 + t2

            val tokenIdHex = derived.sliceArray(0 until 32).joinToString("") { "%02x".format(it) }
            val reqHmacKey = derived.sliceArray(32 until 64)

            val ts = tsOverrideSec ?: (System.currentTimeMillis() / 1000L)
            val nonce = UUID.randomUUID().toString().replace("-", "").take(12)

            val payloadHash = if (!body.isNullOrEmpty()) {
                val payloadNorm = "hawk.1.payload\n${contentType.lowercase()}\n$body\n"
                val digest = MessageDigest.getInstance("SHA-256").digest(payloadNorm.toByteArray(Charsets.UTF_8))
                FirefoxBase64.encodeStandard(digest)
            } else ""

            val normalized = "hawk.1.header\n$ts\n$nonce\n${method.uppercase()}\n$path\n${host.lowercase()}\n$port\n$payloadHash\n\n"
            val macBytes = hmacSha256(reqHmacKey, normalized.toByteArray(Charsets.UTF_8))
            val macB64 = FirefoxBase64.encodeStandard(macBytes)

            return if (payloadHash.isNotEmpty()) {
                """Hawk id="$tokenIdHex", ts="$ts", nonce="$nonce", hash="$payloadHash", mac="$macB64""""
            } else {
                """Hawk id="$tokenIdHex", ts="$ts", nonce="$nonce", mac="$macB64""""
            }
        }

        private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }

        private fun isJwtFresh(jwt: String, minRemainingSec: Long): Boolean {
            return jwtClockPolicy.isFresh(jwt, minRemainingSec)
        }

        private fun encodeConnectHeaders(authority: String, proxyPass: String, userAgent: String): ByteArray {
            val out = ByteArrayOutputStream(256)
            writeHpackLiteralHeader(out, ":method", "CONNECT")
            writeHpackLiteralHeader(out, ":authority", authority)
            writeHpackLiteralHeader(out, "proxy-authorization", "ProxyPass $proxyPass")
            writeHpackLiteralHeader(out, "user-agent", userAgent)
            return out.toByteArray()
        }

        private fun writeHpackLiteralHeader(out: ByteArrayOutputStream, name: String, value: String) {
            out.write(0x10)
            val nameBytes = name.lowercase().toByteArray(Charsets.US_ASCII)
            writeHpackInt(out, nameBytes.size, 7, 0x00)
            out.write(nameBytes)
            val valBytes = value.toByteArray(Charsets.US_ASCII)
            writeHpackInt(out, valBytes.size, 7, 0x00)
            out.write(valBytes)
        }

        private fun writeHpackInt(out: ByteArrayOutputStream, value: Int, prefixBits: Int, flagsMask: Int) {
            val maxPrefix = (1 shl prefixBits) - 1
            if (value < maxPrefix) {
                out.write(flagsMask or value)
            } else {
                out.write(flagsMask or maxPrefix)
                var rem = value - maxPrefix
                while (rem >= 128) {
                    out.write((rem and 0x7F) or 0x80)
                    rem = rem ushr 7
                }
                out.write(rem)
            }
        }

        // =========================================================================
        // FASTLY ANTI-BOT CHALLENGE (HTTP 406) SOLVER (PoW / PAT / clientmetrics)
        // =========================================================================
        private val fastlyCookies = ConcurrentHashMap<String, String>()

        fun clearCachedSessionState() {
            fastlyCookies.clear()
        }

        private fun captureFastlyCookies(setCookieHeaders: List<String>) {
            for (hdr in setCookieHeaders) {
                val pair = hdr.substringBefore(';').trim()
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    val k = pair.substring(0, eq).trim()
                    val v = pair.substring(eq + 1).trim()
                    if (k.isNotEmpty() && v.isNotEmpty()) {
                        fastlyCookies[k] = v
                    }
                }
            }
        }

        private fun getFastlyCookieHeader(url: String): String {
            if (fastlyCookies.isEmpty()) return ""
            return fastlyCookies.entries.joinToString("; ") { "${it.key}=${it.value}" }
        }

        private fun solveFastlyChallenge(client: OkHttpClient, challengedBaseUrl: String): Boolean {
            val origins = listOf(
                challengedBaseUrl.substringBefore("/v1"),
                "https://accounts.firefox.com",
                "https://api.accounts.firefox.com"
            ).distinct()
            val mediaJson = "application/json; charset=utf-8".toMediaType()
            val alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

            for (origin in origins) {
                try {
                    val pageReq = Request.Builder()
                        .url("$origin/")
                        .header("User-Agent", FIREFOX_DESKTOP_UA)
                        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                        .apply {
                            val c = getFastlyCookieHeader(origin)
                            if (c.isNotBlank()) header("Cookie", c)
                        }
                        .get()
                        .build()

                    var scriptPath: String? = null
                    client.newCall(pageReq).execute().use { resp ->
                        captureFastlyCookies(resp.headers("Set-Cookie"))
                        val html = resp.body?.string().orEmpty()
                        scriptPath = Regex("""(/_fs-ch-[A-Za-z0-9._/-]+)""").find(html)?.groupValues?.get(1)
                    }
                    val sPath = scriptPath ?: continue

                    val scriptReq = Request.Builder()
                        .url(if (sPath.startsWith("http")) sPath else "$origin$sPath")
                        .header("User-Agent", FIREFOX_DESKTOP_UA)
                        .apply {
                            val c = getFastlyCookieHeader(origin)
                            if (c.isNotBlank()) header("Cookie", c)
                        }
                        .get()
                        .build()

                    var scriptBody = ""
                    client.newCall(scriptReq).execute().use { resp ->
                        captureFastlyCookies(resp.headers("Set-Cookie"))
                        scriptBody = resp.body?.string().orEmpty()
                    }
                    if (scriptBody.isBlank()) continue

                    val initMatch = Regex("""init\(\s*(\[[\s\S]*?\])\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)""")
                        .findAll(scriptBody).lastOrNull() ?: continue
                    val challengesRaw = initMatch.groupValues[1]
                    val token = initMatch.groupValues[2]
                    val prefix = initMatch.groupValues[3]

                    val answers = mutableListOf<String>()
                    // Solve PoW challenges: SHA-256(base + 2-char suffix) == targetHash
                    val powMatches = Regex(""""pow"[^}]*?"base"\s*:\s*"([^"]+)"[^}]*?"hash"\s*:\s*"([0-9a-fA-F]{64})"""").findAll(challengesRaw)
                    for (pm in powMatches) {
                        val baseStr = pm.groupValues[1]
                        val targetHash = pm.groupValues[2].lowercase()
                        var solvedSuffix = ""
                        val md = MessageDigest.getInstance("SHA-256")
                        outer@ for (c1 in alpha) {
                            for (c2 in alpha) {
                                val cand = "$baseStr$c1$c2"
                                val digest = md.digest(cand.toByteArray(Charsets.UTF_8))
                                val hex = digest.joinToString("") { "%02x".format(it) }
                                if (hex == targetHash) {
                                    solvedSuffix = "$c1$c2"
                                    break@outer
                                }
                            }
                        }
                        if (solvedSuffix.isNotEmpty()) {
                            answers.add("\"$solvedSuffix\"")
                        }
                    }

                    if (challengesRaw.contains("clientmetrics", ignoreCase = true)) {
                        val metricsJson = """{"userAgent":"$FIREFOX_DESKTOP_UA","language":"en-US","webdriver":false,"hardwareConcurrency":8}"""
                        val b64 = FirefoxBase64.encodeStandard(metricsJson.toByteArray(Charsets.UTF_8))
                        answers.add("\"$b64\"")
                    }

                    val postBackUrl = if (prefix.startsWith("http")) "$prefix/fst-post-back" else "$origin$prefix/fst-post-back"
                    val postBody = """{"token":"$token","data":[${answers.joinToString(",")}]}"""
                    val pbReq = Request.Builder()
                        .url(postBackUrl)
                        .header("User-Agent", FIREFOX_DESKTOP_UA)
                        .header("Origin", origin)
                        .header("Referer", "$origin/")
                        .apply {
                            val c = getFastlyCookieHeader(origin)
                            if (c.isNotBlank()) header("Cookie", c)
                        }
                        .post(postBody.toRequestBody(mediaJson))
                        .build()

                    client.newCall(pbReq).execute().use { resp ->
                        captureFastlyCookies(resp.headers("Set-Cookie"))
                        if (resp.isSuccessful || fastlyCookies.isNotEmpty()) {
                            LogRepository.i("[FirefoxVpn] Fastly anti-bot challenge solved on $origin (cookies=${fastlyCookies.size})", "FirefoxVpn")
                            return true
                        }
                    }
                } catch (_: Exception) {}
            }
            return false
        }

        // =========================================================================
        // FULL RFC 7541 HPACK + APPENDIX B HUFFMAN TREE DECODER
        // Accurately decodes all Indexed, Literal, and Huffman-encoded `:status`
        // headers (including 401 = `48 82 68 01`, 407 = `48 83 68 0e ff`, 200 = `88`).
        // =========================================================================
        private class HuffmanNode {
            var left: HuffmanNode? = null
            var right: HuffmanNode? = null
            var symbol: Int = -1
        }

        private val RFC7541_HUFFMAN_CODES = intArrayOf(
            0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
            0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
            0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
            0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
            0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
            0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
            0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
            0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
            0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
            0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
            0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
            0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
            0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
            0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
            0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
            0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
            0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
            0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
            0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
            0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
            0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
            0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
            0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
            0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
            0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
            0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
            0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
            0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
            0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
            0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
            0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee
        )

        private val RFC7541_HUFFMAN_LENGTHS = intArrayOf(
            13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
            28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
            6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
            5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
            13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
            15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
            6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
            20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
            24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
            22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
            21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
            26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
            19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
            20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
            26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26
        )

        private val huffmanRoot: HuffmanNode by lazy {
            val root = HuffmanNode()
            for (sym in 0 until 256) {
                val code = RFC7541_HUFFMAN_CODES[sym]
                val len = RFC7541_HUFFMAN_LENGTHS[sym]
                var curr = root
                for (bitIdx in (len - 1) downTo 0) {
                    val bit = (code ushr bitIdx) and 1
                    curr = if (bit == 0) {
                        curr.left ?: HuffmanNode().also { curr.left = it }
                    } else {
                        curr.right ?: HuffmanNode().also { curr.right = it }
                    }
                }
                curr.symbol = sym
            }
            root
        }

        private fun decodeHuffmanBytes(buf: ByteArray, offset: Int, len: Int): String {
            if (len <= 0 || offset < 0 || offset + len > buf.size) return ""
            val out = ByteArrayOutputStream(len * 2)
            var curr = huffmanRoot
            for (i in offset until (offset + len)) {
                val b = buf[i].toInt() and 0xFF
                for (bitIdx in 7 downTo 0) {
                    val bit = (b ushr bitIdx) and 1
                    val next = if (bit == 0) curr.left else curr.right
                    if (next == null) {
                        return String(out.toByteArray(), Charsets.ISO_8859_1)
                    }
                    if (next.symbol != -1) {
                        out.write(next.symbol)
                        curr = huffmanRoot
                    } else {
                        curr = next
                    }
                }
            }
            return String(out.toByteArray(), Charsets.ISO_8859_1)
        }

        private fun readHpackInt(buf: ByteArray, posRef: IntArray, end: Int, prefixBits: Int): Int {
            var pos = posRef[0]
            if (pos >= end) return -1
            val mask = (1 shl prefixBits) - 1
            var value = buf[pos].toInt() and mask
            pos++
            if (value < mask) {
                posRef[0] = pos
                return value
            }
            var shift = 0
            while (pos < end) {
                val b = buf[pos].toInt() and 0xFF
                pos++
                value += (b and 0x7F) shl shift
                if ((b and 0x80) == 0) break
                shift += 7
                if (shift > 28) break
            }
            posRef[0] = pos
            return value
        }

        private fun readHpackString(buf: ByteArray, posRef: IntArray, end: Int): String {
            val pos = posRef[0]
            if (pos >= end) return ""
            val isHuffman = (buf[pos].toInt() and 0x80) != 0
            val strLen = readHpackInt(buf, posRef, end, 7)
            val start = posRef[0]
            if (strLen <= 0 || start + strLen > end) {
                posRef[0] = end
                return ""
            }
            posRef[0] = start + strLen
            return if (isHuffman) {
                decodeHuffmanBytes(buf, start, strLen)
            } else {
                String(buf, start, strLen, Charsets.ISO_8859_1)
            }
        }

        private fun staticTableName(index: Int): String = when (index) {
            1 -> ":authority"
            2, 3 -> ":method"
            4, 5 -> ":path"
            6, 7 -> ":scheme"
            in 8..14 -> ":status"
            15 -> "accept-charset"
            16 -> "accept-encoding"
            17 -> "accept-language"
            18 -> "accept-ranges"
            19 -> "accept"
            20 -> "access-control-allow-origin"
            21 -> "age"
            22 -> "allow"
            23 -> "authorization"
            24 -> "cache-control"
            25 -> "content-disposition"
            26 -> "content-encoding"
            27 -> "content-language"
            28 -> "content-length"
            29 -> "content-location"
            30 -> "content-range"
            31 -> "content-type"
            32 -> "cookie"
            33 -> "date"
            34 -> "etag"
            35 -> "expect"
            36 -> "expires"
            37 -> "from"
            38 -> "host"
            39 -> "if-match"
            40 -> "if-modified-since"
            41 -> "if-none-match"
            42 -> "if-range"
            43 -> "if-unmodified-since"
            44 -> "last-modified"
            45 -> "link"
            46 -> "location"
            47 -> "max-forwards"
            48 -> "proxy-authenticate"
            49 -> "proxy-authorization"
            50 -> "range"
            51 -> "referer"
            52 -> "refresh"
            53 -> "retry-after"
            54 -> "server"
            55 -> "set-cookie"
            56 -> "strict-transport-security"
            57 -> "transfer-encoding"
            58 -> "user-agent"
            59 -> "vary"
            60 -> "via"
            61 -> "www-authenticate"
            else -> ""
        }

        private fun staticTableStatus(index: Int): Int = when (index) {
            8 -> 200
            9 -> 204
            10 -> 206
            11 -> 304
            12 -> 400
            13 -> 404
            14 -> 500
            else -> -1
        }

        internal fun decodeH2HeadersStateful(
            buf: ByteArray,
            offset: Int,
            len: Int,
            dynamicTable: MutableList<Pair<String, String>>
        ): H2DecodedHeaders {
            if (len <= 0 || offset < 0 || offset >= buf.size) return H2DecodedHeaders(-1, emptyMap())
            val end = minOf(buf.size, offset + len)
            val posRef = intArrayOf(offset)
            val headers = linkedMapOf<String, String>()
            var resolvedStatus = -1

            fun resolveName(nameIdx: Int): String = when {
                nameIdx == 0 -> readHpackString(buf, posRef, end).lowercase()
                nameIdx in 1..61 -> staticTableName(nameIdx)
                else -> dynamicTable.getOrNull(nameIdx - 62)?.first.orEmpty()
            }

            fun insertDynamic(name: String, value: String) {
                dynamicTable.add(0, name to value)
                var totalBytes = 0
                var cutoff = dynamicTable.size
                for (i in dynamicTable.indices) {
                    totalBytes += dynamicTable[i].first.length + dynamicTable[i].second.length + 32
                    if (totalBytes > 4096) {
                        cutoff = i
                        break
                    }
                }
                while (dynamicTable.size > cutoff) {
                    dynamicTable.removeAt(dynamicTable.lastIndex)
                }
            }

            while (posRef[0] < end) {
                val b0 = buf[posRef[0]].toInt() and 0xFF
                when {
                    // 1. Indexed Header Field (RFC 7541 Section 6.1: 1xxxxxxx)
                    (b0 and 0x80) != 0 -> {
                        val idx = readHpackInt(buf, posRef, end, 7)
                        if (idx <= 61) {
                            val st = staticTableStatus(idx)
                            if (st > 0) {
                                resolvedStatus = st
                                headers[":status"] = st.toString()
                            } else {
                                val nm = staticTableName(idx)
                                if (nm.isNotEmpty()) headers[nm] = ""
                            }
                        } else {
                            val entry = dynamicTable.getOrNull(idx - 62)
                            if (entry != null) {
                                headers[entry.first] = entry.second
                                if (entry.first == ":status") {
                                    entry.second.trim().toIntOrNull()?.let { resolvedStatus = it }
                                }
                            }
                        }
                    }
                    // 2. Literal Header Field with Incremental Indexing (RFC 7541 Section 6.2.1: 01xxxxxx)
                    (b0 and 0xC0) == 0x40 -> {
                        val nameIdx = readHpackInt(buf, posRef, end, 6)
                        val name = resolveName(nameIdx)
                        val value = readHpackString(buf, posRef, end)
                        if (name.isNotEmpty()) {
                            insertDynamic(name, value)
                            headers[name] = value
                            if (name == ":status" || nameIdx in 8..14) {
                                value.trim().toIntOrNull()?.let { resolvedStatus = it }
                            }
                        }
                    }
                    // 3. Dynamic Table Size Update (RFC 7541 Section 6.3: 001xxxxx)
                    (b0 and 0xE0) == 0x20 -> {
                        val maxSz = readHpackInt(buf, posRef, end, 5)
                        if (maxSz == 0) dynamicTable.clear()
                    }
                    // 4. Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                    else -> {
                        val nameIdx = readHpackInt(buf, posRef, end, 4)
                        val name = resolveName(nameIdx)
                        val value = readHpackString(buf, posRef, end)
                        if (name.isNotEmpty()) {
                            headers[name] = value
                            if (name == ":status" || nameIdx in 8..14) {
                                value.trim().toIntOrNull()?.let { resolvedStatus = it }
                            }
                        }
                    }
                }
            }
            return H2DecodedHeaders(if (resolvedStatus > 0) resolvedStatus else 502, headers)
        }

        fun decodeH2Status(buf: ByteArray, offset: Int, len: Int): Int {
            return decodeH2HeadersStateful(buf, offset, len, mutableListOf()).status
        }

        private fun dialViaSocks5(
            socksHost: String,
            socksPort: Int,
            targetHost: String,
            targetPort: Int,
            timeoutMs: Int
        ): Socket? {
            val sock = Socket()
            return try {
                sock.connect(InetSocketAddress(socksHost, socksPort), timeoutMs)
                sock.soTimeout = timeoutMs
                val ins = DataInputStream(sock.getInputStream())
                val out = sock.getOutputStream()

                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                if (ins.read() != 0x05 || ins.read() != 0x00) {
                    sock.close()
                    return null
                }

                val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
                val req = ByteArray(7 + hostBytes.size)
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
                req[4] = hostBytes.size.toByte()
                System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
                req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
                req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
                out.write(req)
                out.flush()

                val rVer = ins.read()
                val rRep = ins.read()
                ins.read()
                val rAtyp = ins.read()
                if (rVer != 0x05 || rRep != 0x00) {
                    sock.close()
                    return null
                }
                val skip = when (rAtyp) {
                    0x01 -> 6
                    0x04 -> 18
                    0x03 -> ins.readUnsignedByte() + 2
                    else -> 6
                }
                ins.readFully(ByteArray(skip))
                sock
            } catch (_: Exception) {
                runCatching { sock.close() }
                null
            }
        }

        private fun readAsciiLine(ins: InputStream): String? {
            val sb = StringBuilder()
            while (true) {
                val b = ins.read()
                if (b < 0) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) break
                if (b != '\r'.code) sb.append(b.toChar())
            }
            return sb.toString()
        }
    }
}
