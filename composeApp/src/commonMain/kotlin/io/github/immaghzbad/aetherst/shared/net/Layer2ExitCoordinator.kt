package io.github.immaghzbad.aetherst.shared.net

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.milliseconds

/**
 * Coordinates Layer-2 exit listeners (`CUSTOM_WG`, `CUSTOM_SOCKS5`, `FIREFOX_VPN`) with
 * single-flight serialization, generation tokens, actual-bound-port reuse, and SOCKS5
 * readiness verification before switching downstream consumers (`ActiveProxyProvider`,
 * `ProxyFrontend`, `SocksTunBridge`, or `HevTun2SocksEngine`).
 */
class Layer2ExitCoordinator(
    private val portAvailabilityProbe: (Int) -> Boolean = { port -> isLoopbackPortAvailable(port) },
    private val freePortAllocator: (Set<Int>) -> Int = { excluded -> allocateFreeLoopbackPort(excluded) },
    private val socks5ReadinessProbe: (String, Int, Int) -> Boolean = { host, port, timeoutMs ->
        probeSocks5ReadyOnce(host, port, timeoutMs)
    }
) {
    interface ManagedExitTunnel {
        val configKey: String
        val boundPort: Int
        val monitorsHealth: Boolean get() = false
        val verifiedExitIp: String? get() = null
        fun isHealthy(): Boolean
        /**
         * Attempts to refresh the upstream session in-place while retaining [boundPort].
         * When true, the local SOCKS5 ServerSocket stays open on the exact same port.
         */
        fun tryInPlaceRefresh(): Boolean = false
        fun stop()
    }

    data class ExitResolution(
        val handle: ManagedExitTunnel,
        val host: String,
        val port: Int,
        val reused: Boolean,
        val keptPreviousOnFailure: Boolean = false
    )

    private val mutex = Mutex()
    private val generation = AtomicLong(0L)
    @Volatile private var currentHandle: ManagedExitTunnel? = null
    @Volatile private var inFlightHandle: ManagedExitTunnel? = null

    fun currentGeneration(): Long = generation.get()

    fun activeHandle(): ManagedExitTunnel? = currentHandle

    fun isCurrentHealthy(configKey: String? = null): Boolean {
        val h = currentHandle ?: return false
        if (configKey != null && h.configKey != configKey) return false
        return h.isHealthy()
    }

    /**
     * Immediately increments the generation and stops any active or in-flight tunnel without
     * waiting on slow handshakes, so user disconnects and attempt cancellations abort cleanly.
     */
    fun invalidateAndStopNow(): Long {
        val newGen = generation.incrementAndGet()
        val active = currentHandle
        currentHandle = null
        val inflight = inFlightHandle
        inFlightHandle = null
        runCatching { inflight?.stop() }
        if (active != null && active !== inflight) {
            runCatching { active.stop() }
        }
        return newGen
    }

    suspend fun resolveNonConflictingPort(
        preferredPort: Int,
        excludePorts: Set<Int>,
        waitReleaseMs: Long = 0L,
        isCancelled: () -> Boolean = { false }
    ): Int {
        if (preferredPort in 1..65535 && preferredPort !in excludePorts) {
            if (portAvailabilityProbe(preferredPort)) return preferredPort
            if (waitReleaseMs > 0L) {
                val deadline = System.currentTimeMillis() + waitReleaseMs
                while (System.currentTimeMillis() < deadline) {
                    if (isCancelled()) throw CancellationException("Exit port allocation cancelled")
                    delay(50.milliseconds)
                    if (portAvailabilityProbe(preferredPort)) return preferredPort
                }
            }
        }
        return freePortAllocator(excludePorts)
    }

    suspend fun acquireOrReuseExit(
        configKey: String,
        preferredPort: Int,
        excludePorts: Set<Int>,
        forceRefresh: Boolean,
        isCancelled: () -> Boolean = { false },
        createCandidate: suspend (listenPort: Int, registerInFlight: (ManagedExitTunnel) -> Unit) -> ManagedExitTunnel,
        onTargetVerified: suspend (host: String, port: Int) -> Unit = { _, _ -> },
        onCleared: suspend () -> Unit = {}
    ): ExitResolution = mutex.withLock {
        val entryGen = generation.get()
        fun ensureActiveGen() {
            if (isCancelled() || generation.get() != entryGen) {
                throw CancellationException("Layer-2 exit lifecycle invalidated")
            }
        }
        ensureActiveGen()

        val existing = currentHandle
        val sameConfig = existing != null && existing.configKey == configKey
        val existingHealthy = existing != null && existing.isHealthy()

        if (!forceRefresh && sameConfig && existingHealthy) {
            val port = existing!!.boundPort
            if (awaitSocks5Ready("127.0.0.1", port, retries = 3, delayMs = 60L, isCancelled = { isCancelled() || generation.get() != entryGen })) {
                ensureActiveGen()
                onTargetVerified("127.0.0.1", port)
                return@withLock ExitResolution(
                    handle = existing,
                    host = "127.0.0.1",
                    port = port,
                    reused = true
                )
            }
        }

        // When forceRefresh is requested on the same config, first attempt an in-place
        // upstream session refresh so the authoritative listener port (e.g. 10810) never changes.
        if (forceRefresh && sameConfig && existing != null) {
            val refreshedInPlace = runCatching { existing.tryInPlaceRefresh() }.getOrDefault(false)
            if (refreshedInPlace && existing.isHealthy()) {
                val port = existing.boundPort
                if (awaitSocks5Ready("127.0.0.1", port, retries = 4, delayMs = 60L, isCancelled = { isCancelled() || generation.get() != entryGen })) {
                    ensureActiveGen()
                    onTargetVerified("127.0.0.1", port)
                    return@withLock ExitResolution(
                        handle = existing,
                        host = "127.0.0.1",
                        port = port,
                        reused = true
                    )
                }
            }
        }

        // Stop the previous exit tunnel before allocating the replacement port so the replacement
        // rebinds the authoritative preferredPort (e.g. 10810) instead of ping-ponging to an ephemeral port.
        val preservePrevious = false
        if (existing != null) {
            currentHandle = null
            runCatching { existing.stop() }
            runCatching { onCleared() }
        }

        val candidateExclude = excludePorts
        val candidatePort = resolveNonConflictingPort(
            preferredPort = preferredPort,
            excludePorts = candidateExclude,
            waitReleaseMs = if (existing == null) 0L else 800L,
            isCancelled = { isCancelled() || generation.get() != entryGen }
        )
        ensureActiveGen()

        var candidate: ManagedExitTunnel? = null
        try {
            candidate = createCandidate(candidatePort) { pending ->
                inFlightHandle = pending
                if (isCancelled() || generation.get() != entryGen) {
                    runCatching { pending.stop() }
                }
            }
            ensureActiveGen()

            val socksReady = candidate.isHealthy() && awaitSocks5Ready(
                host = "127.0.0.1",
                port = candidate.boundPort,
                retries = 15,
                delayMs = 100L,
                isCancelled = { isCancelled() || generation.get() != entryGen }
            )
            if (!socksReady) {
                throw IllegalStateException("Layer-2 exit listener 127.0.0.1:${candidate.boundPort} failed SOCKS5 readiness probe")
            }

            ensureActiveGen()
            onTargetVerified("127.0.0.1", candidate.boundPort)
            currentHandle = candidate
            if (preservePrevious && existing != null && existing !== candidate) {
                runCatching { existing.stop() }
            }
            return@withLock ExitResolution(
                handle = candidate,
                host = "127.0.0.1",
                port = candidate.boundPort,
                reused = false
            )
        } catch (t: Throwable) {
            if (candidate != null) {
                runCatching { candidate.stop() }
            }
            if (t is CancellationException) throw t

            if (preservePrevious && existing != null && generation.get() == entryGen && !isCancelled()) {
                val stillAlive = existing.isHealthy() && awaitSocks5Ready("127.0.0.1", existing.boundPort, retries = 2, delayMs = 50L)
                if (stillAlive) {
                    LogRepository.w(
                        "[Layer2Exit] Replacement failed (${t.message}); retaining healthy previous exit on 127.0.0.1:${existing.boundPort}",
                        "Layer2Exit"
                    )
                    currentHandle = existing
                    onTargetVerified("127.0.0.1", existing.boundPort)
                    return@withLock ExitResolution(
                        handle = existing,
                        host = "127.0.0.1",
                        port = existing.boundPort,
                        reused = true,
                        keptPreviousOnFailure = true
                    )
                }
                currentHandle = null
                runCatching { existing.stop() }
                runCatching { onCleared() }
            }
            throw t
        } finally {
            inFlightHandle = null
        }
    }

    private suspend fun awaitSocks5Ready(
        host: String,
        port: Int,
        retries: Int,
        delayMs: Long,
        isCancelled: () -> Boolean = { false }
    ): Boolean {
        if (port !in 1..65535) return false
        repeat(retries.coerceAtLeast(1)) { attempt ->
            if (isCancelled()) return false
            if (socks5ReadinessProbe(host, port, 800)) return true
            if (attempt + 1 < retries) delay(delayMs.milliseconds)
        }
        return false
    }

    companion object {
        fun isLoopbackPortAvailable(port: Int): Boolean {
            if (port !in 1..65535) return false
            return runCatching {
                ServerSocket(port, 1, InetAddress.getByName("127.0.0.1")).use { true }
            }.getOrDefault(false)
        }

        fun allocateFreeLoopbackPort(excludePorts: Set<Int> = emptySet()): Int {
            for (attempt in 0 until 24) {
                val port = runCatching {
                    ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
                }.getOrNull() ?: continue
                if (port in 1024..65535 && port !in excludePorts) return port
            }
            return (10820..10950).firstOrNull { it !in excludePorts && isLoopbackPortAvailable(it) } ?: 10820
        }

        fun probeSocks5ReadyOnce(host: String = "127.0.0.1", port: Int, timeoutMs: Int = 800): Boolean {
            if (port !in 1..65535) return false
            return runCatching {
                Socket().use { sock ->
                    sock.tcpNoDelay = true
                    sock.soTimeout = timeoutMs
                    sock.connect(InetSocketAddress(host, port), timeoutMs)
                    val out = sock.getOutputStream()
                    val ins = sock.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val b0 = ins.read()
                    val b1 = ins.read()
                    b0 == 0x05 && b1 == 0x00
                }
            }.getOrDefault(false)
        }
    }
}
