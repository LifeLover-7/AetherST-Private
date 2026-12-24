package io.github.immaghzbad.aetherst.shared.net

import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * DNS question key used for deduplicating concurrent queries and caching answers across
 * simultaneous A/AAAA bursts on TUN startups and media loads.
 */
data class DnsQuestionKey(
    val qname: String,
    val qtype: Int,
    val qclass: Int
)

data class CachedDnsEntry(
    val wireResponse: ByteArray,
    val expiresAtMs: Long,
    val negative: Boolean
) {
    fun isExpired(nowMs: Long): Boolean = nowMs >= expiresAtMs
}

/**
 * Thread-safe, zero-leak DNS response cache with single-flight query coalescing.
 *
 * Patches the caller's 2-byte transaction ID when returning cached answers so burst queries
 * from browsers and messengers hit cache without spawning redundant SOCKS5 TCP connections.
 */
class DnsQueryCache(
    private val maxEntries: Int = 1024,
    // Battery: DNS misses each cost a full TCP/53 flow through the exit. Keep answers
    // usable for at least 30s and retain short-TTL CDN/push answers up to 15 minutes
    // (negative answers 30s..120s) so chatty system services stop re-resolving the same
    // domains every few seconds.
    private val minPositiveTtlSec: Long = 30L,
    private val maxPositiveTtlSec: Long = 900L,
    private val minNegativeTtlSec: Long = 30L,
    private val maxNegativeTtlSec: Long = 120L,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val entries = ConcurrentHashMap<DnsQuestionKey, CachedDnsEntry>()
    private val inFlight = ConcurrentHashMap<DnsQuestionKey, CompletableFuture<ByteArray?>>()
    private val recentFailures = ConcurrentHashMap<DnsQuestionKey, Long>()

    val cacheHits = AtomicLong(0)
    val cacheMisses = AtomicLong(0)
    val coalescedHits = AtomicLong(0)
    val failureBackoffHits = AtomicLong(0)

    fun getCached(query: ByteArray): ByteArray? {
        val key = extractQuestionKey(query) ?: return null
        val now = clockMs()
        val entry = entries[key] ?: return null
        if (entry.isExpired(now)) {
            entries.remove(key, entry)
            return null
        }
        cacheHits.incrementAndGet()
        return patchTxId(entry.wireResponse, query)
    }

    /**
     * Resolves a DNS query via cache or coalesced single-flight [upstreamLookup].
     * Any concurrent callers asking the exact same question share a single upstream call,
     * including bounded negative backoff when the leader fails so bursts do not retry-storm.
     */
    fun resolveCoalesced(
        query: ByteArray,
        inFlightWaitMs: Long = 3800L,
        failureBackoffMs: Long = 1500L,
        upstreamLookup: (ByteArray) -> ByteArray?
    ): ByteArray? {
        val key = extractQuestionKey(query) ?: return upstreamLookup(query)
        val cached = getCached(query)
        if (cached != null) return cached

        val failUntil = recentFailures[key]
        if (failUntil != null) {
            if (clockMs() < failUntil) {
                failureBackoffHits.incrementAndGet()
                return null
            }
            recentFailures.remove(key, failUntil)
        }

        cacheMisses.incrementAndGet()
        val created = CompletableFuture<ByteArray?>()
        val existing = inFlight.putIfAbsent(key, created)
        if (existing != null) {
            val shared = runCatching { existing.get(inFlightWaitMs, TimeUnit.MILLISECONDS) }.getOrNull()
            if (shared != null) {
                coalescedHits.incrementAndGet()
                return patchTxId(shared, query)
            }
            // Leader failed or timed out: avoid a thundering herd of duplicate upstream queries.
            return null
        }

        return try {
            val fresh = upstreamLookup(query)
            if (fresh != null) {
                recentFailures.remove(key)
                put(query, fresh)
            } else if (failureBackoffMs > 0L) {
                if (recentFailures.size >= 512) recentFailures.clear()
                recentFailures[key] = clockMs() + failureBackoffMs
            }
            created.complete(fresh)
            fresh
        } catch (t: Throwable) {
            if (failureBackoffMs > 0L) {
                if (recentFailures.size >= 512) recentFailures.clear()
                recentFailures[key] = clockMs() + failureBackoffMs
            }
            created.complete(null)
            throw t
        } finally {
            inFlight.remove(key, created)
        }
    }

    fun put(query: ByteArray, response: ByteArray) {
        if (response.size < 12) return
        val key = extractQuestionKey(query) ?: return
        val rcode = response[3].toInt() and 0x0F
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        val now = clockMs()

        // Only cache NOERROR (0) and NXDOMAIN (3); never cache SERVFAIL/REFUSED/FORMERR.
        val isNegative: Boolean
        val ttlSec: Long
        when {
            rcode == 0 && anCount > 0 -> {
                isNegative = false
                ttlSec = extractMinAnswerTtlSeconds(response).coerceIn(minPositiveTtlSec, maxPositiveTtlSec)
            }
            rcode == 3 || (rcode == 0 && anCount == 0) -> {
                isNegative = true
                ttlSec = extractMinAuthorityTtlSeconds(response).coerceIn(minNegativeTtlSec, maxNegativeTtlSec)
            }
            else -> return
        }

        if (entries.size >= maxEntries) {
            evictExpiredOrOldest(now)
        }
        entries[key] = CachedDnsEntry(
            wireResponse = response.copyOf(),
            expiresAtMs = now + ttlSec * 1000L,
            negative = isNegative
        )
    }

    fun clear() {
        entries.clear()
        recentFailures.clear()
        inFlight.values.forEach { it.cancel(false) }
        inFlight.clear()
    }

    fun size(): Int = entries.size

    private fun evictExpiredOrOldest(now: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (e.value.isExpired(now)) it.remove()
        }
        var trim = entries.size - (maxEntries * 3 / 4)
        val overflowIt = entries.entries.iterator()
        while (trim > 0 && overflowIt.hasNext()) {
            overflowIt.next()
            overflowIt.remove()
            trim--
        }
    }

    companion object {
        fun patchTxId(responseTemplate: ByteArray, query: ByteArray): ByteArray {
            if (responseTemplate.size < 2 || query.size < 2) return responseTemplate.copyOf()
            val copy = responseTemplate.copyOf()
            copy[0] = query[0]
            copy[1] = query[1]
            return copy
        }

        fun extractQuestionKey(packet: ByteArray): DnsQuestionKey? {
            if (packet.size < 17) return null
            val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
            if (qdCount != 1) return null
            val sb = StringBuilder()
            var pos = 12
            var steps = 0
            while (pos < packet.size && steps++ < 64) {
                val len = packet[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) != 0) return null // Unexpected pointer in question
                if (pos + 1 + len >= packet.size) return null
                if (sb.isNotEmpty()) sb.append('.')
                sb.append(String(packet, pos + 1, len, Charsets.UTF_8))
                pos += len + 1
            }
            if (pos + 4 > packet.size) return null
            val qtype = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val qclass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            val name = sb.toString().lowercase(Locale.ROOT).trimEnd('.')
            if (name.isEmpty()) return null
            return DnsQuestionKey(name, qtype, qclass)
        }

        fun extractMinAnswerTtlSeconds(response: ByteArray): Long {
            return parseSectionMinTtl(response, wantAuthority = false) ?: 60L
        }

        fun extractMinAuthorityTtlSeconds(response: ByteArray): Long {
            return parseSectionMinTtl(response, wantAuthority = true) ?: 15L
        }

        private fun skipDnsName(data: ByteArray, start: Int): Int {
            var pos = start
            var jumps = 0
            while (pos < data.size && jumps++ < 64) {
                val len = data[pos].toInt() and 0xFF
                if (len == 0) return pos + 1
                if ((len and 0xC0) == 0xC0) {
                    return if (pos + 1 < data.size) pos + 2 else -1
                }
                pos += len + 1
            }
            return -1
        }

        private fun parseSectionMinTtl(response: ByteArray, wantAuthority: Boolean): Long? {
            if (response.size < 12) return null
            val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
            val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
            val nsCount = ((response[8].toInt() and 0xFF) shl 8) or (response[9].toInt() and 0xFF)

            var pos = 12
            repeat(qdCount) {
                pos = skipDnsName(response, pos)
                if (pos < 0 || pos + 4 > response.size) return null
                pos += 4
            }

            var minTtl: Long? = null
            repeat(anCount) {
                pos = skipDnsName(response, pos)
                if (pos < 0 || pos + 10 > response.size) return minTtl
                val ttl = (((response[pos + 4].toLong() and 0xFF) shl 24) or
                    ((response[pos + 5].toLong() and 0xFF) shl 16) or
                    ((response[pos + 6].toLong() and 0xFF) shl 8) or
                    (response[pos + 7].toLong() and 0xFF))
                val rdLen = ((response[pos + 8].toInt() and 0xFF) shl 8) or (response[pos + 9].toInt() and 0xFF)
                pos += 10 + rdLen
                if (pos > response.size) return minTtl
                if (!wantAuthority) {
                    minTtl = minTtl?.let { minOf(it, ttl) } ?: ttl
                }
            }

            if (!wantAuthority) return minTtl

            repeat(nsCount) {
                pos = skipDnsName(response, pos)
                if (pos < 0 || pos + 10 > response.size) return minTtl
                val ttl = (((response[pos + 4].toLong() and 0xFF) shl 24) or
                    ((response[pos + 5].toLong() and 0xFF) shl 16) or
                    ((response[pos + 6].toLong() and 0xFF) shl 8) or
                    (response[pos + 7].toLong() and 0xFF))
                val rdLen = ((response[pos + 8].toInt() and 0xFF) shl 8) or (response[pos + 9].toInt() and 0xFF)
                pos += 10 + rdLen
                if (pos > response.size) return minTtl
                minTtl = minTtl?.let { minOf(it, ttl) } ?: ttl
            }
            return minTtl
        }
    }
}

/**
 * Admission and lifecycle tracker that cleanly separates short-lived pending SOCKS5
 * handshakes from already-established streaming TCP/UDP sessions, preventing thread-pool
 * saturation from shedding new connections while healthy long-lived sockets stay open.
 */
class TunFlowAdmissionController(
    val maxPendingHandshakes: Int = 128,
    val maxActiveTcp: Int = 512,
    val maxActiveUdp: Int = 256,
    val softPressurePercent: Int = 75
) {
    private val pendingHandshakes = AtomicInteger(0)

    fun pendingCount(): Int = pendingHandshakes.get().coerceAtLeast(0)

    fun isUnderPressure(activeTcp: Int, activeUdp: Int): Boolean {
        return pendingHandshakes.get() >= (maxPendingHandshakes * softPressurePercent) / 100 ||
            activeTcp >= (maxActiveTcp * softPressurePercent) / 100 ||
            activeUdp >= (maxActiveUdp * softPressurePercent) / 100
    }

    fun tryAcquireHandshake(isTcp: Boolean, activeTcp: Int, activeUdp: Int): Boolean {
        val overActiveLimit = if (isTcp) activeTcp > maxActiveTcp else activeUdp > maxActiveUdp
        if (overActiveLimit) return false
        val current = pendingHandshakes.incrementAndGet()
        if (current > maxPendingHandshakes) {
            pendingHandshakes.decrementAndGet()
            return false
        }
        return true
    }

    fun releaseHandshake() {
        while (true) {
            val cur = pendingHandshakes.get()
            if (cur <= 0) return
            if (pendingHandshakes.compareAndSet(cur, cur - 1)) return
        }
    }
}

data class FlowEvictionCandidate<K>(
    val key: K,
    val lastActivityMs: Long,
    val connected: Boolean,
    val clientClosed: Boolean
)

object TunEvictionPlanner {
    /**
     * Selects expired, half-closed idle, or (when over soft capacity) oldest idle flows.
     * Half-closed flows where the app already sent FIN are reclaimed rapidly after [halfClosedIdleMs].
     */
    fun <K> selectEvictableKeys(
        candidates: List<FlowEvictionCandidate<K>>,
        nowMs: Long,
        normalIdleMs: Long,
        unconnectedTimeoutMs: Long = 10_000L,
        halfClosedIdleMs: Long = 5_000L,
        forcePressureTarget: Int = 0,
        maxToEvict: Int = 64
    ): List<K> {
        if (candidates.isEmpty() || maxToEvict <= 0) return emptyList()
        val chosen = ArrayList<K>(minOf(maxToEvict, candidates.size))
        val remaining = ArrayList<FlowEvictionCandidate<K>>()

        for (item in candidates) {
            if (chosen.size >= maxToEvict) break
            val age = (nowMs - item.lastActivityMs).coerceAtLeast(0L)
            val expired = when {
                !item.connected && age >= unconnectedTimeoutMs -> true
                item.clientClosed && age >= halfClosedIdleMs -> true
                age >= normalIdleMs -> true
                else -> false
            }
            if (expired) {
                chosen.add(item.key)
            } else {
                remaining.add(item)
            }
        }

        if (chosen.size < maxToEvict && forcePressureTarget > 0 && remaining.isNotEmpty()) {
            val needMore = minOf(maxToEvict - chosen.size, forcePressureTarget)
            remaining.sortedBy { it.lastActivityMs }
                .take(needMore)
                .forEach { chosen.add(it.key) }
        }

        return chosen
    }
}

/**
 * Cooldown and epoch guard for a shared SOCKS5 UDP ASSOCIATE relay so transient
 * upstream resets or control-socket EOF never permanently poison multiplex UDP.
 */
class SharedUdpAssociateTracker(
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private val lock = Any()
    private val epoch = AtomicLong(0L)
    private var activeRelay: InetSocketAddress? = null
    private var activeUpstreamKey: String = ""
    private var everEstablished = false
    private var consecutiveFailures = 0
    private var cooldownUntilMs = 0L

    fun currentRelay(upstreamKey: String): InetSocketAddress? = synchronized(lock) {
        if (upstreamKey == activeUpstreamKey) activeRelay else null
    }

    fun isInCooldown(): Boolean = synchronized(lock) {
        clockMs() < cooldownUntilMs
    }

    fun markEstablished(upstreamKey: String, relay: InetSocketAddress): Long = synchronized(lock) {
        val nextEpoch = epoch.incrementAndGet()
        activeUpstreamKey = upstreamKey
        activeRelay = relay
        everEstablished = true
        consecutiveFailures = 0
        cooldownUntilMs = 0L
        nextEpoch
    }

    fun recordEstablishFailure() = synchronized(lock) {
        consecutiveFailures++
        val delayMs = when {
            everEstablished && consecutiveFailures <= 2 -> 2_000L
            consecutiveFailures == 1 -> 3_000L
            consecutiveFailures == 2 -> 10_000L
            else -> 30_000L
        }
        cooldownUntilMs = clockMs() + delayMs
    }

    fun invalidateIfEpoch(expectedEpoch: Long): Boolean = synchronized(lock) {
        if (epoch.get() == expectedEpoch && activeRelay != null) {
            activeRelay = null
            activeUpstreamKey = ""
            true
        } else {
            false
        }
    }

    fun invalidateIfRelay(relay: InetSocketAddress): Boolean = synchronized(lock) {
        if (activeRelay == relay) {
            activeRelay = null
            activeUpstreamKey = ""
            true
        } else {
            false
        }
    }

    fun reset(clearCooldown: Boolean) = synchronized(lock) {
        epoch.incrementAndGet()
        activeRelay = null
        activeUpstreamKey = ""
        if (clearCooldown) {
            consecutiveFailures = 0
            cooldownUntilMs = 0L
            everEstablished = false
        }
    }
}
