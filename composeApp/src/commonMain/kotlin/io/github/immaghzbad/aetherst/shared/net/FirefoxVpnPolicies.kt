package io.github.immaghzbad.aetherst.shared.net

import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket

/**
 * API-24+ safe Base64 helpers backed by Okio (already bundled in commonMain), avoiding
 * `java.util.Base64` NoClassDefFoundError on Android 7.0 / 7.1 (API 24-25).
 */
object FirefoxBase64 {
    fun encodeStandard(bytes: ByteArray): String = bytes.toByteString().base64()

    fun encodeUrlNoPadding(bytes: ByteArray): String =
        bytes.toByteString().base64Url().trimEnd('=')

    fun decodeUrlSafe(encoded: String): ByteArray? {
        val clean = encoded.trim()
        if (clean.isEmpty()) return null
        val standard = clean.replace('-', '+').replace('_', '/')
        val padLen = (4 - (standard.length % 4)) % 4
        val padded = standard + "=".repeat(padLen)
        return padded.decodeBase64()?.toByteArray()
    }
}

data class ParsedJwtClaims(
    val nbfEpochSec: Long?,
    val iatEpochSec: Long?,
    val expEpochSec: Long?
)

/**
 * Clock-skew aware JWT validator ported from `Diercohen/foxhole-vpn` (`guardian.ts`):
 * calibrates server clock offset from HTTP `Date` headers (or JWT `iat`) and enforces both
 * `nbf` (not-before) and `exp` bounds against adjusted wall-clock time.
 */
class FirefoxJwtClockPolicy(
    private val localNowMs: () -> Long = { System.currentTimeMillis() }
) {
    private val serverOffsetSec = AtomicLong(0L)

    fun currentOffsetSeconds(): Long = serverOffsetSec.get()

    fun adjustedNowSeconds(): Long = (localNowMs() / 1000L) + serverOffsetSec.get()

    fun calibrateFromHttpDate(dateHeader: String?): Long? {
        val raw = dateHeader?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parsedMs = runCatching {
            SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss z", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("GMT")
            }.parse(raw)?.time
        }.getOrNull() ?: return null
        val parsedEpochSec = parsedMs / 1000L
        val localSec = localNowMs() / 1000L
        val delta = parsedEpochSec - localSec
        serverOffsetSec.set(delta)
        return delta
    }

    fun calibrateFromJwtIfDrifted(jwt: String, driftThresholdSec: Long = 60L) {
        if (serverOffsetSec.get() != 0L) return
        val claims = parseClaims(jwt) ?: return
        val serverAnchor = claims.iatEpochSec ?: claims.nbfEpochSec ?: return
        val delta = serverAnchor - (localNowMs() / 1000L)
        if (kotlin.math.abs(delta) >= driftThresholdSec) {
            serverOffsetSec.set(delta)
        }
    }

    fun resetCalibration() {
        serverOffsetSec.set(0L)
    }

    fun isFresh(jwt: String, minRemainingSec: Long = 30L): Boolean {
        val claims = parseClaims(jwt) ?: return false
        val nowSec = adjustedNowSeconds()
        if (claims.nbfEpochSec != null && nowSec < claims.nbfEpochSec - 5L) {
            return false
        }
        val exp = claims.expEpochSec ?: return true
        return exp - nowSec > minRemainingSec
    }

    companion object {
        fun parseClaims(jwt: String): ParsedJwtClaims? {
            val parts = jwt.trim().split(".")
            if (parts.size != 3) return null
            val bytes = FirefoxBase64.decodeUrlSafe(parts[1]) ?: return null
            val payloadJson = String(bytes, Charsets.UTF_8)
            val nbf = Regex(""""nbf"\s*:\s*(\d+)""").find(payloadJson)?.groupValues?.get(1)?.toLongOrNull()
            val iat = Regex(""""iat"\s*:\s*(\d+)""").find(payloadJson)?.groupValues?.get(1)?.toLongOrNull()
            val exp = Regex(""""exp"\s*:\s*(\d+)""").find(payloadJson)?.groupValues?.get(1)?.toLongOrNull()
            return ParsedJwtClaims(nbfEpochSec = nbf, iatEpochSec = iat, expEpochSec = exp)
        }
    }
}

/**
 * Coalesces concurrent Guardian ProxyPass refreshes triggered by `x-fastly-proxy-auth-failed`
 * across parallel CONNECT streams so only one upstream refresh request executes per pass rotation.
 */
class SingleFlightProxyPassRefresher(
    private val refreshCooldownMs: Long = 2_000L,
    private val nowMs: () -> Long = { System.currentTimeMillis() }
) {
    private val lock = Any()
    private var inFlight: CompletableFuture<String?>? = null
    private var lastRejectedToken: String? = null
    private var lastRefreshedToken: String? = null
    private var lastRefreshAtMs: Long = 0L

    fun onPassRefused(rejectedToken: String, currentToken: String, fetcher: () -> String?): String? {
        val cleanRejected = rejectedToken.trim()
        val cleanCurrent = currentToken.trim()
        // Another stream already rotated to a newer pass; return it immediately without hammering Guardian
        if (cleanCurrent.isNotEmpty() && cleanCurrent != cleanRejected) {
            return cleanCurrent
        }

        val leaderFuture: CompletableFuture<String?>
        val amLeader: Boolean
        synchronized(lock) {
            val existing = inFlight
            if (existing != null) {
                leaderFuture = existing
                amLeader = false
            } else if (
                cleanRejected == lastRejectedToken &&
                !lastRefreshedToken.isNullOrBlank() &&
                lastRefreshedToken != cleanRejected &&
                nowMs() - lastRefreshAtMs < refreshCooldownMs
            ) {
                return lastRefreshedToken
            } else {
                leaderFuture = CompletableFuture()
                inFlight = leaderFuture
                amLeader = true
            }
        }

        if (!amLeader) {
            return runCatching { leaderFuture.get(15, TimeUnit.SECONDS) }.getOrNull()
        }

        return try {
            val fresh = runCatching { fetcher() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
            synchronized(lock) {
                lastRejectedToken = cleanRejected
                lastRefreshedToken = fresh
                lastRefreshAtMs = nowMs()
                inFlight = null
            }
            leaderFuture.complete(fresh)
            fresh
        } catch (t: Throwable) {
            synchronized(lock) {
                inFlight = null
            }
            leaderFuture.complete(null)
            null
        }
    }

    fun reset() = synchronized(lock) {
        inFlight?.cancel(false)
        inFlight = null
        lastRejectedToken = null
        lastRefreshedToken = null
        lastRefreshAtMs = 0L
    }
}

/**
 * Bounded pool of pre-handshaked HTTP/1.1 TLS sockets for the active Mozilla Fastly edge
 * (modeled after `foxhole-vpn`'s `WARM = 4`, `WARM_IDLE_MS = 100s` pool).
 *
 * Cuts per-stream connect latency by reusing ready TLS handshakes without HTTP/2's
 * 64 KB upload flow-control limit on Fastly edges.
 */
class WarmHttp1TlsPool(
    val maxWarm: Int = 4,
    val idleTtlMs: Long = 100_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private data class WarmEntry(
        val socket: SSLSocket,
        val createdAtMs: Long
    )

    private val lock = Any()
    private val idle = ConcurrentLinkedDeque<WarmEntry>()
    private var activeEdgeKey: String = ""
    private var inFlightWarmups: Int = 0

    fun activeKey(): String = synchronized(lock) { activeEdgeKey }

    fun size(): Int {
        pruneExpired()
        return idle.size
    }

    fun switchEdge(edgeKey: String) {
        val toClose = mutableListOf<SSLSocket>()
        synchronized(lock) {
            if (edgeKey == activeEdgeKey) return
            activeEdgeKey = edgeKey
            while (idle.isNotEmpty()) {
                idle.pollFirst()?.socket?.let { toClose.add(it) }
            }
        }
        toClose.forEach { runCatching { it.close() } }
    }

    fun borrow(edgeKey: String): SSLSocket? {
        pruneExpired()
        synchronized(lock) {
            if (edgeKey != activeEdgeKey) return null
            while (idle.isNotEmpty()) {
                val candidate = idle.pollFirst() ?: break
                val s = candidate.socket
                if (!s.isClosed && s.isConnected && (clockMs() - candidate.createdAtMs) < idleTtlMs) {
                    return s
                }
                runCatching { s.close() }
            }
        }
        return null
    }

    fun offerIfNeeded(edgeKey: String): Boolean = synchronized(lock) {
        if (activeEdgeKey.isEmpty()) activeEdgeKey = edgeKey
        if (edgeKey != activeEdgeKey) return false
        if (idle.size + inFlightWarmups >= maxWarm) return false
        inFlightWarmups++
        true
    }

    fun completeWarmup(edgeKey: String, socket: SSLSocket?) {
        var keep = false
        synchronized(lock) {
            if (inFlightWarmups > 0) inFlightWarmups--
            if (socket != null && edgeKey == activeEdgeKey && !socket.isClosed && socket.isConnected && idle.size < maxWarm) {
                idle.offerLast(WarmEntry(socket, clockMs()))
                keep = true
            }
        }
        if (!keep && socket != null) {
            runCatching { socket.close() }
        }
    }

    fun closeAll() {
        val toClose = mutableListOf<SSLSocket>()
        synchronized(lock) {
            activeEdgeKey = ""
            inFlightWarmups = 0
            while (idle.isNotEmpty()) {
                idle.pollFirst()?.socket?.let { toClose.add(it) }
            }
        }
        toClose.forEach { runCatching { it.close() } }
    }

    private fun pruneExpired() {
        val now = clockMs()
        val expired = mutableListOf<SSLSocket>()
        synchronized(lock) {
            val it = idle.iterator()
            while (it.hasNext()) {
                val entry = it.next()
                if (entry.socket.isClosed || !entry.socket.isConnected || now - entry.createdAtMs >= idleTtlMs) {
                    it.remove()
                    expired.add(entry.socket)
                }
            }
        }
        expired.forEach { runCatching { it.close() } }
    }
}

/**
 * Races multiple parallel socket dial attempts (up to [routes]) and returns the fastest connected
 * socket, immediately closing all losers (modeled after `foxhole-vpn` `dialFirst` / `ROUTES = 4`
 * to avoid Iran's slow ISP route ECMP hashes).
 */
fun raceParallelDials(
    routes: Int,
    dialOnce: () -> Socket?
): Socket? {
    val count = routes.coerceIn(1, 4)
    if (count == 1) return dialOnce()

    val winner = CompletableFuture<Socket?>()
    val remaining = java.util.concurrent.atomic.AtomicInteger(count)
    val threads = ArrayList<Thread>(count)
    for (idx in 0 until count) {
        val t = Thread({
            val s = runCatching { dialOnce() }.getOrNull()
            if (s != null) {
                if (!winner.complete(s)) {
                    runCatching { s.close() }
                }
            } else if (remaining.decrementAndGet() == 0) {
                winner.complete(null)
            }
        }, "FirefoxVPN-DialRace-$idx").apply {
            isDaemon = true
            start()
        }
        threads.add(t)
    }
    return runCatching { winner.get(15, TimeUnit.SECONDS) }.getOrNull()
}

/**
 * RFC 9298 HTTP Datagram Capsule codec used by Firefox VPN's HTTP/2 `connect-udp` streams
 * (`type = 0`, QUIC ports 80/443 suppressed per `foxhole-vpn/src/udp.ts`).
 */
object HttpCapsuleCodec {
    private val QUIC_PORTS = setOf(80, 443)

    fun isQuicOrProhibitedUdpPort(port: Int, refusedPortsUntilMs: Map<Int, Long>, nowMs: Long): Boolean {
        if (port in QUIC_PORTS) return true
        val until = refusedPortsUntilMs[port] ?: return false
        return until > nowMs
    }

    fun encodeDatagramCapsule(payload: ByteArray): ByteArray {
        val lenBytes = encodeVarint(payload.size.toLong())
        val out = ByteArray(1 + lenBytes.size + payload.size)
        out[0] = 0x00 // DATAGRAM capsule type = 0
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.size)
        System.arraycopy(payload, 0, out, 1 + lenBytes.size, payload.size)
        return out
    }

    fun decodeNextDatagram(buffer: ByteArray, length: Int): Pair<ByteArray?, Int> {
        var pos = 0
        while (pos < length) {
            val typePair = decodeVarint(buffer, pos, length) ?: return null to pos
            val (capType, afterType) = typePair
            val lenPair = decodeVarint(buffer, afterType, length) ?: return null to pos
            val (capLen, afterLen) = lenPair
            if (capLen < 0 || capLen > 65536) return null to length
            val payloadEnd = afterLen + capLen.toInt()
            if (payloadEnd > length) return null to pos
            val slice = if (capType == 0L) buffer.copyOfRange(afterLen, payloadEnd) else null
            if (slice != null) {
                return slice to payloadEnd
            }
            pos = payloadEnd
        }
        return null to pos
    }

    fun encodeVarint(value: Long): ByteArray = when {
        value <= 63 -> byteArrayOf(value.toInt().toByte())
        value <= 16_383 -> byteArrayOf(
            ((value ushr 8) or 0x40).toInt().toByte(),
            (value and 0xFF).toByte()
        )
        value <= 1_073_741_823 -> byteArrayOf(
            ((value ushr 24) or 0x80).toInt().toByte(),
            ((value ushr 16) and 0xFF).toInt().toByte(),
            ((value ushr 8) and 0xFF).toInt().toByte(),
            (value and 0xFF).toInt().toByte()
        )
        else -> throw IllegalArgumentException("Varint out of range: $value")
    }

    fun decodeVarint(buf: ByteArray, start: Int, limit: Int): Pair<Long, Int>? {
        if (start >= limit) return null
        val first = buf[start].toInt() and 0xFF
        val len = 1 shl (first ushr 6)
        if (start + len > limit) return null
        var v = (first and 0x3F).toLong()
        for (i in 1 until len) {
            v = (v shl 8) or (buf[start + i].toLong() and 0xFF)
        }
        return v to (start + len)
    }
}

internal fun extractFastlyAuthFailed(headers: Map<String, String>): Boolean {
    return headers.keys.any { it.equals("x-fastly-proxy-auth-failed", ignoreCase = true) }
}

internal fun resolveFirefoxEdgePort(host: String, explicitPort: Int?): Int {
    if (explicitPort != null && explicitPort in 1..65535) return explicitPort
    val lower = host.trim().lowercase(Locale.ROOT)
    return if (lower.contains("fastly-masque")) 2499 else 443
}
