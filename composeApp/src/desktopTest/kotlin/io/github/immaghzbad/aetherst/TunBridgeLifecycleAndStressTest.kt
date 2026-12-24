package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.net.DnsQueryCache
import io.github.immaghzbad.aetherst.shared.net.FlowEvictionCandidate
import io.github.immaghzbad.aetherst.shared.net.SharedUdpAssociateTracker
import io.github.immaghzbad.aetherst.shared.net.TunEvictionPlanner
import io.github.immaghzbad.aetherst.shared.net.TunFlowAdmissionController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class TunBridgeLifecycleAndStressTest {

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write(byteArrayOf(((qtype ushr 8) and 0xFF).toByte(), (qtype and 0xFF).toByte(), 0x00, 0x01))
        return out.toByteArray()
    }

    private fun buildDnsResponse(query: ByteArray, ttlSec: Int, rcode: Int = 0, answerCount: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query[0].toInt())
        out.write(query[1].toInt())
        out.write(0x81)
        out.write((0x80 or (rcode and 0x0F)))
        out.write(byteArrayOf(0x00, 0x01))
        out.write(byteArrayOf(0x00, answerCount.toByte()))
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x00))
        out.write(query, 12, query.size - 12)
        repeat(answerCount) { idx ->
            out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01))
            out.write(byteArrayOf(
                ((ttlSec ushr 24) and 0xFF).toByte(),
                ((ttlSec ushr 16) and 0xFF).toByte(),
                ((ttlSec ushr 8) and 0xFF).toByte(),
                (ttlSec and 0xFF).toByte()
            ))
            out.write(byteArrayOf(0x00, 0x04, 149.toByte(), 154.toByte(), 167.toByte(), (50 + idx).toByte()))
        }
        return out.toByteArray()
    }

    @Test
    fun `dns cache coalesces 64 parallel A bursts into one upstream query with patched txids`() {
        val nowMs = AtomicLong(1_000L)
        val cache = DnsQueryCache(clockMs = { nowMs.get() })
        val upstreamCalls = AtomicInteger(0)
        val firstEntered = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(64)
        val results = arrayOfNulls<ByteArray>(64)

        val futures = (0 until 64).map { idx ->
            pool.submit {
                val q = buildDnsQuery(0x2000 + idx, "api.telegram.org")
                results[idx] = cache.resolveCoalesced(q, inFlightWaitMs = 5000L) { raw ->
                    upstreamCalls.incrementAndGet()
                    firstEntered.countDown()
                    allowFinish.await(3, TimeUnit.SECONDS)
                    buildDnsResponse(raw, ttlSec = 120)
                }
            }
        }
        assertTrue(firstEntered.await(2, TimeUnit.SECONDS))
        Thread.sleep(60)
        allowFinish.countDown()
        futures.forEach { it.get(5, TimeUnit.SECONDS) }
        pool.shutdown()

        assertEquals("64 concurrent burst queries must collapse into 1 upstream call", 1, upstreamCalls.get())
        for (idx in 0 until 64) {
            val resp = results[idx]
            assertNotNull("Missing response for caller $idx", resp)
            val txId = ((resp!![0].toInt() and 0xFF) shl 8) or (resp[1].toInt() and 0xFF)
            assertEquals("Cached/coalesced response must preserve caller txId", 0x2000 + idx, txId)
        }

        // Subsequent cache hit serves immediately with updated txId and 0 upstream calls
        val fastHit = cache.getCached(buildDnsQuery(0x7777, "API.TELEGRAM.ORG"))
        assertNotNull(fastHit)
        assertEquals(0x77, fastHit!![0].toInt() and 0xFF)
        assertEquals(0x77, fastHit[1].toInt() and 0xFF)
        assertEquals(1, upstreamCalls.get())

        // Advance past clamped TTL -> cache expires cleanly
        nowMs.addAndGet(125_000L)
        assertNull(cache.getCached(buildDnsQuery(0x8888, "api.telegram.org")))
    }

    @Test
    fun `dns cache never caches SERVFAIL and bounds negative NXDOMAIN ttl`() {
        val nowMs = AtomicLong(10_000L)
        val cache = DnsQueryCache(clockMs = { nowMs.get() })
        val q = buildDnsQuery(0x1111, "missing.example")
        val servfail = buildDnsResponse(q, ttlSec = 60, rcode = 2, answerCount = 0)
        cache.put(q, servfail)
        assertNull("SERVFAIL must never be cached", cache.getCached(q))

        val nx = buildDnsResponse(q, ttlSec = 600, rcode = 3, answerCount = 0)
        cache.put(q, nx)
        assertNotNull("NXDOMAIN should be short-cached", cache.getCached(q))
        nowMs.addAndGet(29_000L)
        assertNotNull("Negative cache must survive a 30s burst window", cache.getCached(q))
        nowMs.addAndGet(2_000L)
        assertNull("Negative answer without an SOA TTL must expire after the 30s minimum", cache.getCached(q))
    }

    @Test
    fun `dns cache keeps very short positive answers for at least 30s and long ones up to 15 minutes`() {
        val nowMs = AtomicLong(20_000L)
        val cache = DnsQueryCache(clockMs = { nowMs.get() })
        val shortQ = buildDnsQuery(0x4111, "push.example")
        cache.put(shortQ, buildDnsResponse(shortQ, ttlSec = 3))
        nowMs.addAndGet(20_000L)
        assertNotNull("TTL=3 answers must be retained for the 30s minimum", cache.getCached(shortQ))
        nowMs.addAndGet(11_000L)
        assertNull("Short answer must expire after the 30s minimum", cache.getCached(shortQ))

        val longQ = buildDnsQuery(0x4222, "cdn.example")
        cache.put(longQ, buildDnsResponse(longQ, ttlSec = 86_400))
        nowMs.addAndGet(899_000L)
        assertNotNull("Long-TTL answer should still be cached before 15 minutes", cache.getCached(longQ))
        nowMs.addAndGet(2_000L)
        assertNull("Positive cache TTL must be capped at 900s", cache.getCached(longQ))
    }

    @Test
    fun `idle wait sleeps until expiry and never returns zero`() {
        val monitor = io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor
        assertEquals(60_000L, monitor.computeIdleWaitMs(nowElapsedMs = 1_000L, lastActivityElapsedMs = 1_000L, idleTimeoutMs = 60_000L))
        assertEquals(15_000L, monitor.computeIdleWaitMs(nowElapsedMs = 46_000L, lastActivityElapsedMs = 1_000L, idleTimeoutMs = 60_000L))
        assertEquals(1L, monitor.computeIdleWaitMs(nowElapsedMs = 90_000L, lastActivityElapsedMs = 1_000L, idleTimeoutMs = 60_000L))
    }

    @Test
    fun `established long-lived streams do not consume pending handshake slots`() {
        val admission = TunFlowAdmissionController(maxPendingHandshakes = 64, maxActiveTcp = 512, maxActiveUdp = 256)
        // Simulate 250 active established flows already running
        val activeTcp = 250
        for (i in 0 until 64) {
            assertTrue("Handshake $i should be admitted while activeTcp=$activeTcp", admission.tryAcquireHandshake(true, activeTcp, 12))
            // Handshake finishes cleanly -> pending slot released while session stays active
            admission.releaseHandshake()
        }
        assertEquals(0, admission.pendingCount())
        assertTrue(admission.tryAcquireHandshake(true, 300, 40))
    }

    @Test
    fun `eviction planner reclaims half-closed idle and stale flows before active ones`() {
        val now = 200_000L
        val candidates = listOf(
            FlowEvictionCandidate("active-stream", now - 2_000L, connected = true, clientClosed = false),
            FlowEvictionCandidate("half-closed-old", now - 8_000L, connected = true, clientClosed = true),
            FlowEvictionCandidate("stuck-syn", now - 12_000L, connected = false, clientClosed = false),
            FlowEvictionCandidate("idle-long", now - 130_000L, connected = true, clientClosed = false)
        )
        val picked = TunEvictionPlanner.selectEvictableKeys(candidates, nowMs = now, normalIdleMs = 120_000L)
        assertEquals(setOf("half-closed-old", "stuck-syn", "idle-long"), picked.toSet())
        assertFalse(picked.contains("active-stream"))

        // Under pressure, oldest remaining flow can also be shed while healthy recent stays unless requested
        val forced = TunEvictionPlanner.selectEvictableKeys(candidates, nowMs = now, normalIdleMs = 120_000L, forcePressureTarget = 1)
        assertEquals(4, forced.size)
    }

    @Test
    fun `shared udp associate invalidates cleanly on epoch mismatch and recovers from temporary cooldown`() {
        val nowMs = AtomicLong(1_000L)
        val tracker = SharedUdpAssociateTracker(clockMs = { nowMs.get() })
        val relay1 = InetSocketAddress("127.0.0.1", 40001)
        val epoch1 = tracker.markEstablished("127.0.0.1:2020", relay1)
        assertEquals(relay1, tracker.currentRelay("127.0.0.1:2020"))
        assertFalse(tracker.isInCooldown())

        // Stale epoch cannot invalidate newer established relay
        val relay2 = InetSocketAddress("127.0.0.1", 40002)
        val epoch2 = tracker.markEstablished("127.0.0.1:2020", relay2)
        assertFalse(tracker.invalidateIfEpoch(epoch1))
        assertEquals(relay2, tracker.currentRelay("127.0.0.1:2020"))
        assertTrue(tracker.invalidateIfEpoch(epoch2))
        assertNull(tracker.currentRelay("127.0.0.1:2020"))

        // Transient establish failure triggers brief cooldown, not permanent bricking
        tracker.recordEstablishFailure()
        assertTrue(tracker.isInCooldown())
        nowMs.addAndGet(3_500L)
        assertFalse(tracker.isInCooldown())
    }

    @Test
    fun `dns coalesce suppresses thundering herd retries during upstream outage and recovers after backoff`() {
        val nowMs = AtomicLong(50_000L)
        val cache = DnsQueryCache(clockMs = { nowMs.get() })
        val upstreamCalls = AtomicInteger(0)
        val firstEntered = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(32)

        val futures = (0 until 32).map { idx ->
            pool.submit<ByteArray?> {
                val q = buildDnsQuery(0x3000 + idx, "stalled-ipv6.example", qtype = 28)
                cache.resolveCoalesced(q, inFlightWaitMs = 2_000L, failureBackoffMs = 1_500L) {
                    upstreamCalls.incrementAndGet()
                    firstEntered.countDown()
                    allowFinish.await(2, TimeUnit.SECONDS)
                    null
                }
            }
        }
        assertTrue(firstEntered.await(2, TimeUnit.SECONDS))
        Thread.sleep(40)
        allowFinish.countDown()
        futures.forEach { assertNull(it.get(4, TimeUnit.SECONDS)) }
        pool.shutdown()

        assertEquals("Failing 32-way burst must not trigger retry storm", 1, upstreamCalls.get())

        // Immediate retry within failure backoff window is suppressed cleanly
        val immediate = cache.resolveCoalesced(buildDnsQuery(0x3999, "stalled-ipv6.example", qtype = 28), failureBackoffMs = 1_500L) {
            upstreamCalls.incrementAndGet()
            buildDnsResponse(it, ttlSec = 60)
        }
        assertNull(immediate)
        assertEquals(1, upstreamCalls.get())

        // After backoff expires, next query reaches upstream and caches success
        nowMs.addAndGet(1_600L)
        val recovered = cache.resolveCoalesced(buildDnsQuery(0x3AAA, "stalled-ipv6.example", qtype = 28), failureBackoffMs = 1_500L) {
            upstreamCalls.incrementAndGet()
            buildDnsResponse(it, ttlSec = 60)
        }
        assertNotNull(recovered)
        assertEquals(2, upstreamCalls.get())
    }
}
