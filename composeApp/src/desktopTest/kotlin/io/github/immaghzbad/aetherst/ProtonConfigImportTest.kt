package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.net.LocalHttpToSocks5Bridge
import io.github.immaghzbad.aetherst.shared.net.ProtonConfigImportPolicy
import io.github.immaghzbad.aetherst.shared.util.WireGuardConfigParser
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

class ProtonConfigImportTest {

    private val closables = mutableListOf<() -> Unit>()

    @After
    fun tearDown() {
        ActiveProxyProvider.firefoxVpnPort = null
        ActiveProxyProvider.customWgPort = null
        ActiveProxyProvider.psiphonProxyUrl = null
        closables.asReversed().forEach { runCatching { it() } }
        closables.clear()
    }

    private fun sampleConf(name: String, endpoint: String, privKey: String, pubKey: String, addr4: String = "10.2.0.2/32"): String =
        """
        # $name
        [Interface]
        PrivateKey = $privKey
        Address = $addr4, fc00:bbbb:bbbb:bb01::2/128
        DNS = 10.2.0.1

        [Peer]
        PublicKey = $pubKey
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = $endpoint
        """.trimIndent()

    @Test
    fun `multi-download merges multiple distinct Proton configs and deduplicates identical downloads`() {
        val kPriv1 = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val kPub1 = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        val kPriv2 = "cCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
        val kPub2 = "dDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD="
        val kPriv3 = "eEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE="
        val kPub3 = "fFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF="

        val cfg1 = WireGuardConfigParser.parse(sampleConf("NL-FREE#1", "185.159.157.10:51820", kPriv1, kPub1))
        val cfg2 = WireGuardConfigParser.parse(sampleConf("US-FREE#2", "149.34.244.20:51820", kPriv2, kPub2))
        val cfg3 = WireGuardConfigParser.parse(sampleConf("JP-FREE#3", "138.199.15.30:51820", kPriv3, kPub3))
        assertTrue(cfg1.isValid() && cfg2.isValid() && cfg3.isValid())

        var list = emptyList<CustomWireGuardConfig>()
        val r1 = ProtonConfigImportPolicy.mergeConfig(list, cfg1)!!
        assertTrue(r1.inserted)
        assertFalse(r1.duplicateReplaced)
        assertEquals(1, r1.totalCount)
        list = r1.profiles

        val r2 = ProtonConfigImportPolicy.mergeConfig(list, cfg2)!!
        assertTrue(r2.inserted)
        assertEquals(2, r2.totalCount)
        list = r2.profiles

        val r3 = ProtonConfigImportPolicy.mergeConfig(list, cfg3)!!
        assertTrue(r3.inserted)
        assertEquals(3, r3.totalCount)
        list = r3.profiles

        // Re-downloading same key+endpoint replaces cleanly in place instead of cloning to 4 entries
        val rDup = ProtonConfigImportPolicy.mergeConfig(list, cfg2.copy(mtu = 1120))!!
        assertFalse(rDup.inserted)
        assertTrue(rDup.duplicateReplaced)
        assertEquals(3, rDup.totalCount)
        assertEquals(1120, rDup.activeConfig.mtu)

        // Malformed config must be rejected cleanly
        val invalid = WireGuardConfigParser.parse("[Interface]\nPrivateKey = short\n[Peer]")
        assertNull(ProtonConfigImportPolicy.mergeConfig(list, invalid))

        // Log sanitization never exposes private or preshared keys
        val sanitized = ProtonConfigImportPolicy.sanitizeForLog(cfg1.copy(presharedKey = kPriv3))
        assertFalse("PrivateKey leaked into log!", sanitized.contains(kPriv1))
        assertFalse("PresharedKey leaked into log!", sanitized.contains(kPriv3))
        assertTrue(sanitized.contains("priv=[REDACTED]"))
    }

    @Test
    fun `loopback http-to-socks5 bridge routes WebView downloads across active exit node protocol`() {
        val expectedConf = sampleConf(
            "Proton-NL",
            "185.159.157.99:51820",
            "gGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG=",
            "hHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH="
        )
        val running = AtomicBoolean(true)
        val originServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        closables.add { running.set(false); runCatching { originServer.close() } }
        val originPort = originServer.localPort

        Thread {
            while (running.get()) {
                val c = try { originServer.accept() } catch (_: Exception) { break }
                Thread {
                    c.use { sock ->
                        val ins = sock.getInputStream()
                        val buf = ByteArray(1024)
                        ins.read(buf)
                        val body = expectedConf.toByteArray(Charsets.UTF_8)
                        val out = sock.getOutputStream()
                        out.write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray())
                        out.write(body)
                        out.flush()
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        val mockSocksServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        closables.add { runCatching { mockSocksServer.close() } }
        val mockSocksPort = mockSocksServer.localPort

        Thread {
            while (running.get()) {
                val client = try { mockSocksServer.accept() } catch (_: Exception) { break }
                Thread {
                    client.use { cSock ->
                        val cIn = cSock.getInputStream()
                        val cOut = cSock.getOutputStream()
                        val greet = ByteArray(2)
                        if (cIn.readNBytes(greet, 0, 2) < 2) return@use
                        val nm = greet[1].toInt() and 0xFF
                        if (nm > 0) cIn.readNBytes(ByteArray(nm), 0, nm)
                        cOut.write(byteArrayOf(0x05, 0x00))
                        cOut.flush()

                        val hdr = ByteArray(4)
                        if (cIn.readNBytes(hdr, 0, 4) < 4) return@use
                        val host = when (hdr[3].toInt() and 0xFF) {
                            0x03 -> {
                                val len = cIn.read()
                                String(cIn.readNBytes(len), Charsets.UTF_8)
                            }
                            0x01 -> InetAddress.getByAddress(cIn.readNBytes(4)).hostAddress
                            else -> return@use
                        }
                        val p = cIn.readNBytes(2)
                        val port = ((p[0].toInt() and 0xFF) shl 8) or (p[1].toInt() and 0xFF)
                        val upstream = Socket("127.0.0.1", originPort)
                        cOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                        cOut.flush()
                        assertEquals("proton.local", host)
                        assertEquals(originPort, port)
                        upstream.use { up ->
                            val t = Thread {
                                runCatching { cIn.transferTo(up.getOutputStream()) }
                                runCatching { up.shutdownOutput() }
                            }.apply { isDaemon = true; start() }
                            up.getInputStream().transferTo(cOut)
                            t.join(2000)
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        ActiveProxyProvider.firefoxVpnPort = mockSocksPort
        val cfg = AetherConfig(exitNodeMode = ExitNodeMode.FIREFOX_VPN)
        val resolvedPort = LocalHttpToSocks5Bridge.resolveActiveUpstreamSocksPort(cfg)
        assertEquals(mockSocksPort, resolvedPort)

        val bridge = LocalHttpToSocks5Bridge("127.0.0.1", resolvedPort)
        closables.add { bridge.close() }
        val httpPort = bridge.start()

        val downloaded = Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", httpPort), 3000)
            s.soTimeout = 5000
            val out = s.getOutputStream()
            out.write("GET http://proton.local:$originPort/proton.conf HTTP/1.1\r\nHost: proton.local:$originPort\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            String(s.getInputStream().readBytes(), Charsets.UTF_8)
        }
        assertTrue("Expected full bridged Proton config over HTTP->SOCKS5, got:\n$downloaded", downloaded.contains("185.159.157.99:51820"))
        assertNotNull(WireGuardConfigParser.parse(downloaded.substringAfter("\r\n\r\n")).takeIf { it.isValid() })
    }

    @Test
    fun `background Proton config import is permitted while Firefox VPN or other exit node is active without switching mode`() {
        val kPriv1 = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val kPub1 = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        val newWg = WireGuardConfigParser.parse(sampleConf("CH#1", "185.159.157.88:51820", kPriv1, kPub1))
        assertTrue(newWg.isValid())

        val firefoxActiveCfg = AetherConfig(exitNodeMode = ExitNodeMode.FIREFOX_VPN, firefoxVpnToken = "tok-123")
        val updatedWhileConnected = firefoxActiveCfg.copy(
            customWgConfig = newWg,
            customWgProfiles = listOf(newWg),
            customWgAutoSelect = true
        )
        assertTrue(
            "Saving Proton configs while connected on Firefox VPN must be permitted without disconnect",
            ProtonConfigImportPolicy.isBackgroundProtonSaveAllowed(firefoxActiveCfg, updatedWhileConnected)
        )

        val switchingModeAttempt = firefoxActiveCfg.copy(
            exitNodeMode = ExitNodeMode.CUSTOM_WG,
            customWgConfig = newWg
        )
        assertFalse(
            "Changing active exitNodeMode must still require disconnecting first",
            ProtonConfigImportPolicy.isBackgroundProtonSaveAllowed(firefoxActiveCfg, switchingModeAttempt)
        )

        val changingPortAttempt = firefoxActiveCfg.copy(
            customWgProfiles = listOf(newWg),
            socksPort = "2099"
        )
        assertFalse(
            "Changing local SOCKS port along with Proton profiles must still require disconnecting first",
            ProtonConfigImportPolicy.isBackgroundProtonSaveAllowed(firefoxActiveCfg, changingPortAttempt)
        )
    }
}
