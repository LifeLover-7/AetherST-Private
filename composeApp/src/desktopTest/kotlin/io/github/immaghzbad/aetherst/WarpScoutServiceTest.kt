package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.net.WarpAccount
import io.github.immaghzbad.aetherst.shared.net.WarpScoutEndpoint
import io.github.immaghzbad.aetherst.shared.net.WarpScoutOptions
import io.github.immaghzbad.aetherst.shared.net.WarpScoutService
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Test

class WarpScoutServiceTest {

    // Real stream-json line emitted by warpscout 0.19.0.
    private val endpointLine =
        """{"event":"endpoint","endpoint":{"endpoint":"162.159.192.1:2408","ip":"162.159.192.1","port":2408,"seen_as":"US","node":"PDX","node_city":"Portland","node_country":"US","ping_ms":null,"tun_ping_ms":0.898,"loss_pct":0,"speed_mbps":null,"measured":true,"torn":false}}"""

    @Test
    fun `parses a real warpscout endpoint event`() {
        val ev = Json.parseToJsonElement(endpointLine).jsonObject
        val ep = WarpScoutService.parseJsonEndpoint(ev["endpoint"]!!.jsonObject)
        assertEquals("162.159.192.1:2408", ep.endpoint)
        assertEquals("162.159.192.1", ep.ip)
        assertEquals(2408, ep.port)
        assertEquals("PDX", ep.node)
        assertEquals("Portland", ep.nodeCity)
        assertEquals("US", ep.nodeCountry)
        assertEquals(0.898, ep.tunPingMs!!, 0.0001)
        assertEquals(0.0, ep.lossPct!!, 0.0001)
        assertEquals(null, ep.pingMs)
        assertEquals(0.898, ep.latencyMs!!, 0.0001)
        assertTrue(ep.measured)
        assertFalse(ep.torn)
        assertTrue(ep.nativeEngine)
        assertTrue(ep.locationLabel.contains("Portland"))
    }

    @Test
    fun `torn endpoints and loss are recognised`() {
        val torn = WarpScoutService.parseJsonEndpoint(
            Json.parseToJsonElement("""{"endpoint":"188.114.96.5:500","torn":true,"loss_pct":40}""").jsonObject
        )
        assertTrue(torn.torn)
        assertEquals(40.0, torn.lossPct!!, 0.001)
        val ordered = WarpScoutService.orderEndpoints(
            listOf(
                WarpScoutEndpoint("b:500", tunPingMs = 30.0, lossPct = 0.0),
                WarpScoutEndpoint("a:500", tunPingMs = 12.0, lossPct = 33.3),
                WarpScoutEndpoint("c:500", pingMs = 5.0, nativeEngine = false),
                WarpScoutEndpoint("d:500", torn = true)
            )
        )
        assertEquals("b:500", ordered.first().endpoint)
        assertEquals("d:500", ordered.last().endpoint)
    }

    @Test
    fun `engine arguments mirror warpscout scan flags`() {
        val args = WarpScoutService.engineArgs(
            java.io.File("/tmp/acc.json"),
            WarpScoutOptions(proto = "awg31", tunPing = true, speedTest = true, samplePerSubnet = 7, timeoutSec = 4, excludeNodes = "dme, fra", extraFlags = "-f -jt 16 -i1 \"none\"")
        )
        assertEquals("scan", args[0])
        assertTrue(args.containsAll(listOf("-stream-json", "-p", "awg31", "-n", "7", "-t", "4", "-P", "-speed", "--no-report")))
        val idx = args.indexOf("-exclude-node")
        assertEquals("DME,FRA", args[idx + 1])
        assertTrue(args.containsAll(listOf("-f", "-jt", "16", "-i1", "none")))
    }

    @Test
    fun `account json roundtrips and rejects incomplete data`() {
        val acc = WarpAccount("id-1", "tok-1", "priv", "peer", "172.16.0.2", "2606:4700::1")
        val parsed = WarpAccount.parse(acc.toJson())
        assertNotNull(parsed)
        assertEquals(acc, parsed)
        assertEquals(null, WarpAccount.parse("""{"id":"x"}"""))
        assertEquals(null, WarpAccount.parse(""))
        assertEquals(null, WarpAccount.parse("not a json"))
    }

    @Test
    fun `sampled targets cover warpscout pools`() {
        val targets = WarpScoutService.sampledTargets(3, kotlin.random.Random(42))
        assertEquals(WarpScoutService.POOLS_V4.size * 3, targets.size)
        assertTrue(targets.contains("162.159.192.1"))
        assertTrue(targets.contains("188.114.99.1"))
        assertTrue(targets.all { it.startsWith("8.") || it.startsWith("162.159.") || it.startsWith("188.114.") })
    }

    @Test
    fun `live warpscout engine registers a WARP account and scans an endpoint`() = runBlocking {
        Assume.assumeTrue("set AETHERST_WARPSCOUT_BIN to run the live engine test", !System.getenv("AETHERST_WARPSCOUT_BIN").isNullOrBlank())
        val acc = WarpScoutService.ensureAccount(null, fresh = true)
        assertTrue(acc.isUsable())
        assertEquals("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", acc.peerPublicKey)
        assertTrue(acc.ipv4.isNotBlank())
        val summary = WarpScoutService.scan(
            account = acc,
            options = WarpScoutOptions(proto = "awg31", tunPing = true, samplePerSubnet = 1, timeoutSec = 2, extraFlags = "-target 162.159.192.1/32")
        )
        println("live warpscout summary: best=${summary.best} working=${summary.working}")
        assertTrue(summary.usedNativeEngine)
        assertTrue(summary.working.isNotEmpty())
    }

    @Test
    fun `sampled targets probe pool gateways first`() {
        val targets = WarpScoutService.sampledTargets(4, kotlin.random.Random(7))
        val gateways = targets.take(WarpScoutService.POOLS_V4.size)
        assertTrue(gateways.all { it.endsWith(".1") })
        assertEquals(targets.size, targets.distinct().size)
    }

    @Test
    fun `live in-app handshake probe finds real WARP endpoints`() = runBlocking {
        Assume.assumeTrue(
            "set AETHERST_INAPP_LIVE=1 to run the live in-app probe test",
            System.getenv("AETHERST_INAPP_LIVE").isNullOrBlank().not()
        )
        val acc = io.github.immaghzbad.aetherst.shared.net.WarpAccountApi.registerOrRotate(null)
        assertTrue(acc.isUsable())
        assertTrue(acc.peerPublicKey.isNotBlank())
        val started = System.nanoTime()
        val summary = WarpScoutService.scanWithInAppProbe(
            acc = acc,
            options = WarpScoutOptions(proto = "awg31", samplePerSubnet = 1, timeoutSec = 2)
        )
        val elapsedMs = (System.nanoTime() - started) / 1_000_000L
        println("live in-app probe: ${summary.working.size}/${summary.total} in ${elapsedMs}ms -> ${summary.working.take(5)}")
        assertTrue(summary.working.isNotEmpty())
        assertTrue(summary.working.all { it.pingMs != null && it.pingMs!! > 0.0 })
        assertTrue(elapsedMs < 60_000L)
    }
}
