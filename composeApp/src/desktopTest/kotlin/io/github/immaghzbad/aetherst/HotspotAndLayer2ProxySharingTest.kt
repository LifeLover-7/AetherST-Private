package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger

class HotspotAndLayer2ProxySharingTest {

    @After
    fun resetActiveProxyState() {
        ActiveProxyProvider.psiphonProxyUrl = null
        ActiveProxyProvider.torProxyUrl = null
        ActiveProxyProvider.customWgPort = null
        ActiveProxyProvider.firefoxVpnPort = null
        ActiveProxyProvider.customSocks5Port = null
        ActiveProxyProvider.layer1SocksPort = null
        ActiveProxyProvider.layer1HttpPort = null
    }

    @Test
    fun desktopRouterBindsZeroZeroZeroZeroWhenHotspotEnabledAndRoutesThroughLayer2() {
        val dummyFile = File.createTempFile("aether-srs", ".srs").apply { deleteOnExit() }
        val bundle = DesktopRoutingManager.SrsBundlePaths(
            geositeIr = dummyFile,
            geoipIr = dummyFile,
            iranCustom = dummyFile
        )

        val hotspotJson = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = 2020,
            routerHttpPort = 2021,
            upstreamSocksPort = 10805,
            srsBundle = bundle,
            bypassIran = true,
            userRules = emptyList(),
            listenAddress = "0.0.0.0"
        )
        val hotspotRoot = Json.parseToJsonElement(hotspotJson).jsonObject
        val inbounds = hotspotRoot["inbounds"]!!.jsonArray.map { it.jsonObject }
        val socksIn = inbounds.first { it["tag"]?.jsonPrimitive?.content == "socks-in" }
        val httpIn = inbounds.first { it["tag"]?.jsonPrimitive?.content == "http-in" }
        assertEquals("0.0.0.0", socksIn["listen"]?.jsonPrimitive?.content)
        assertEquals("2020", socksIn["listen_port"]?.jsonPrimitive?.content)
        assertEquals("0.0.0.0", httpIn["listen"]?.jsonPrimitive?.content)
        assertEquals("2021", httpIn["listen_port"]?.jsonPrimitive?.content)

        val outbounds = hotspotRoot["outbounds"]!!.jsonArray.map { it.jsonObject }
        val tunnelOut = outbounds.first { it["tag"]?.jsonPrimitive?.content == "tunnel-out" }
        assertEquals("socks", tunnelOut["type"]?.jsonPrimitive?.content)
        assertEquals("10805", tunnelOut["server_port"]?.jsonPrimitive?.content)

        val localJson = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = 2020,
            routerHttpPort = 2021,
            upstreamSocksPort = 10810,
            srsBundle = bundle,
            bypassIran = false,
            userRules = emptyList()
        )
        val localRoot = Json.parseToJsonElement(localJson).jsonObject
        val localSocksIn = localRoot["inbounds"]!!.jsonArray.first().jsonObject
        assertEquals("127.0.0.1", localSocksIn["listen"]?.jsonPrimitive?.content)
    }

    @Test
    fun hotspotHttpBridgeChainsDynamicallyThroughActiveLayer2ExitNeverLayer1() {
        val layer1Server = startMockSocksBannerServer("WRONG-LAYER1-WARP")
        val layer2Initial = startMockSocksBannerServer("EXIT-LAYER2-PROTON")
        val layer2Switched = startMockSocksBannerServer("EXIT-LAYER2-FIREFOX")
        val activeUpstream = AtomicInteger(layer2Initial.localPort)

        val httpBridge = LocalHttpToSocks5Bridge(
            upstreamHost = "127.0.0.1",
            upstreamSocksPort = layer2Initial.localPort,
            listenHost = "0.0.0.0",
            requestedListenPort = 0,
            upstreamPortProvider = { activeUpstream.get() }
        )
        try {
            val httpPort = httpBridge.start()
            assertTrue("HTTP hotspot bridge must bind valid port", httpPort in 1..65535)

            // 1. CONNECT request must traverse Layer-2 initial exit, never Layer-1
            val connectResp = sendHttpConnectThroughProxy("127.0.0.1", httpPort, "checkip.example.com", 443)
            assertTrue("Expected Layer-2 Proton banner, got: $connectResp", connectResp.contains("EXIT-LAYER2-PROTON"))
            assertTrue("Must never hit Layer-1 WARP banner", !connectResp.contains("WRONG-LAYER1"))

            // 2. Dynamic Layer-2 port switch must route subsequent HTTP GET traffic to new exit
            activeUpstream.set(layer2Switched.localPort)
            val getResp = sendHttpGetThroughProxy("127.0.0.1", httpPort, "http://checkip.example.com/ip")
            assertTrue("Expected Layer-2 Firefox banner after switch, got: $getResp", getResp.contains("EXIT-LAYER2-FIREFOX"))
            assertTrue("Must never hit Layer-1 WARP banner", !getResp.contains("WRONG-LAYER1"))
        } finally {
            runCatching { httpBridge.close() }
            runCatching { layer1Server.close() }
            runCatching { layer2Initial.close() }
            runCatching { layer2Switched.close() }
        }
    }

    @Test
    fun activeProxyProviderSeparatesLayer1AndCustomSocksPortsCleanly() {
        val cfgCustomSocks = AetherConfig(
            socksPort = "2020",
            httpPort = "2021",
            exitNodeMode = ExitNodeMode.CUSTOM_SOCKS5
        )
        ActiveProxyProvider.layer1SocksPort = 34567
        ActiveProxyProvider.customSocks5Port = 10999
        assertEquals(10999, LocalHttpToSocks5Bridge.resolveActiveUpstreamSocksPort(cfgCustomSocks))
        assertEquals(10999, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(cfgCustomSocks, isDesktopPlatform = false))

        val cfgDirectWithIsolatedLayer1 = AetherConfig(
            socksPort = "2020",
            httpPort = "2021",
            exitNodeMode = ExitNodeMode.DIRECT
        )
        assertEquals(34567, LocalHttpToSocks5Bridge.resolveActiveUpstreamSocksPort(cfgDirectWithIsolatedLayer1))
        assertEquals(34567, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(cfgDirectWithIsolatedLayer1, isDesktopPlatform = false))
        assertEquals(2020, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(cfgDirectWithIsolatedLayer1, isDesktopPlatform = true))
    }

    private fun startMockSocksBannerServer(banner: String): ServerSocket {
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        Thread({
            while (!ss.isClosed) {
                val client = try { ss.accept() } catch (_: Exception) { break }
                Thread({
                    try {
                        val ins = client.getInputStream()
                        val outs = client.getOutputStream()
                        val greet = ByteArray(2)
                        if (ins.read(greet) < 2) return@Thread
                        val nMethods = greet[1].toInt() and 0xFF
                        repeat(nMethods) { ins.read() }
                        outs.write(byteArrayOf(0x05, 0x00))
                        outs.flush()

                        val hdr = ByteArray(4)
                        if (ins.read(hdr) < 4) return@Thread
                        when (hdr[3]) {
                            0x01.toByte() -> ins.readNBytes(6)
                            0x04.toByte() -> ins.readNBytes(18)
                            0x03.toByte() -> {
                                val len = ins.read()
                                if (len > 0) ins.readNBytes(len + 2)
                            }
                        }
                        outs.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                        outs.flush()
                        val payload = "HTTP/1.1 200 OK\r\nContent-Length: ${banner.length}\r\nConnection: close\r\n\r\n$banner"
                        outs.write(payload.toByteArray(StandardCharsets.US_ASCII))
                        outs.flush()
                        runCatching { client.shutdownOutput() }
                        Thread.sleep(30)
                    } catch (_: Exception) {
                    } finally {
                        runCatching { client.close() }
                    }
                }, "MockSocksClient").apply { isDaemon = true; start() }
            }
        }, "MockSocksAccept").apply { isDaemon = true; start() }
        return ss
    }

    private fun sendHttpConnectThroughProxy(proxyHost: String, proxyPort: Int, targetHost: String, targetPort: Int): String {
        Socket(proxyHost, proxyPort).use { sock ->
            sock.soTimeout = 5_000
            val out = sock.getOutputStream()
            out.write("CONNECT $targetHost:$targetPort HTTP/1.1\r\nHost: $targetHost:$targetPort\r\n\r\n".toByteArray())
            out.flush()
            val bytes = sock.getInputStream().readBytes()
            return String(bytes, StandardCharsets.US_ASCII)
        }
    }

    private fun sendHttpGetThroughProxy(proxyHost: String, proxyPort: Int, targetUrl: String): String {
        Socket(proxyHost, proxyPort).use { sock ->
            sock.soTimeout = 5_000
            val out = sock.getOutputStream()
            out.write("GET $targetUrl HTTP/1.1\r\nHost: checkip.example.com\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            val bytes = sock.getInputStream().readBytes()
            return String(bytes, StandardCharsets.US_ASCII)
        }
    }

    @Test
    fun windowsHotspotTunnelModeRoutesToAndroidGateway2028WithBindInterfaceAndKillSwitchException() {
        val dummyFile = File.createTempFile("aether-srs-hotspot", ".srs").apply { deleteOnExit() }
        val bundle = DesktopRoutingManager.SrsBundlePaths(
            geositeIr = dummyFile,
            geoipIr = dummyFile,
            iranCustom = dummyFile
        )

        val hotspotTunJson = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = 2020,
            routerHttpPort = 2021,
            upstreamSocksPort = 2028,
            srsBundle = bundle,
            bypassIran = true,
            userRules = emptyList(),
            bindInterface = "Wi-Fi",
            preferIpv4OnlyDirect = true,
            forceIpv4TunnelDns = true,
            upstreamSocksHost = "192.168.43.1"
        )
        val root = Json.parseToJsonElement(hotspotTunJson).jsonObject
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        val tunnelOut = outbounds.first { it["tag"]?.jsonPrimitive?.content == "tunnel-out" }
        assertEquals("socks", tunnelOut["type"]?.jsonPrimitive?.content)
        assertEquals("192.168.43.1", tunnelOut["server"]?.jsonPrimitive?.content)
        assertEquals("2028", tunnelOut["server_port"]?.jsonPrimitive?.content)
        assertEquals("Wi-Fi", tunnelOut["bind_interface"]?.jsonPrimitive?.content)

        val physInfo = DesktopRoutingManager.PhysicalInterfaceInfo(
            interfaceAlias = "Wi-Fi",
            gateway = "192.168.43.1",
            primaryDns = "192.168.43.1",
            localSubnets = listOf("192.168.43.0/24"),
            localGateways = listOf("192.168.43.1")
        )
        val candidates = DesktopRoutingManager.discoverHotspotGatewayCandidates("", physInfo)
        assertTrue(candidates.isNotEmpty())
        assertEquals("192.168.43.1", candidates.first().gatewayIp)
        assertTrue(candidates.first().autoDiscovered)

        val ksDir = File.createTempFile("ks-hotspot", "dir").apply { delete(); mkdirs(); deleteOnExit() }
        val ksScript = io.github.immaghzbad.aetherst.shared.core.DesktopKillSwitch.buildEnableScript(
            dataDir = ksDir,
            mode = io.github.immaghzbad.aetherst.shared.model.ConnectionMode.HOTSPOT_TUNNEL,
            tunName = "AetherST",
            coreExes = setOf("C:\\AetherST\\sing-box.exe", "C:\\AetherST\\hev-socks5-tunnel.exe"),
            bypassExes = emptySet(),
            strict = false,
            hotspotGatewayIp = "192.168.43.1",
            hotspotSocksPort = 2028
        )
        assertTrue(ksScript.contains("Allow_TUN"))
        assertTrue(ksScript.contains("Allow_HotspotGateway_SOCKS"))
        assertTrue(ksScript.contains("192.168.43.1"))
        assertTrue(ksScript.contains("2028"))
        assertTrue(ksScript.contains("Block_HotspotGateway_DNS_UDP"))
    }
}
