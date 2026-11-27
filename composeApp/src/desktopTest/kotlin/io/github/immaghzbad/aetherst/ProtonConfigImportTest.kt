package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.ProtonProfileSortOrder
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

    @Test
    fun `sorting, favorites filtering, and manual drag reorder preserve all WireGuard cryptographic fields`() {
        val kPriv1 = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val kPub1 = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        val kPriv2 = "cCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
        val kPub2 = "dDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD="
        val kPriv3 = "eEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE="
        val kPub3 = "fFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF="

        // Include legacy record with createdAtMs = 0L alongside newly timestamped records
        val oldLegacy = WireGuardConfigParser.parse(
            sampleConf("Name: Zebra-Legacy", "185.159.157.10:51820", kPriv1, kPub1)
        ).copy(id = "z-1", createdAtMs = 0L, manualOrder = 0, isFavorite = false)
        val alphaNew = WireGuardConfigParser.parse(
            sampleConf("Name: Alpha-Fast", "149.34.244.20:51820", kPriv2, kPub2)
        ).copy(id = "a-2", createdAtMs = 1_700_000_002_000L, manualOrder = 1, isFavorite = true)
        val midMid = WireGuardConfigParser.parse(
            sampleConf("Name: Middle-Node", "138.199.15.30:51820", kPriv3, kPub3)
        ).copy(id = "m-3", createdAtMs = 1_700_000_001_000L, manualOrder = 2, isFavorite = false)

        val profiles = listOf(oldLegacy, alphaNew, midMid)

        // NAME_ASC / NAME_DESC
        assertEquals(
            listOf("a-2", "m-3", "z-1"),
            ProtonConfigImportPolicy.sortProfiles(profiles, ProtonProfileSortOrder.NAME_ASC).map { it.id }
        )
        assertEquals(
            listOf("z-1", "m-3", "a-2"),
            ProtonConfigImportPolicy.sortProfiles(profiles, ProtonProfileSortOrder.NAME_DESC).map { it.id }
        )

        // NEWEST_FIRST keeps legacy 0L after real timestamps (never fake-stamping 0L as newest)
        assertEquals(
            listOf("a-2", "m-3", "z-1"),
            ProtonConfigImportPolicy.sortProfiles(profiles, ProtonProfileSortOrder.NEWEST_FIRST).map { it.id }
        )

        // FAVORITES_FIRST & favoritesOnly filter
        assertEquals(
            "a-2",
            ProtonConfigImportPolicy.sortProfiles(profiles, ProtonProfileSortOrder.FAVORITES_FIRST).first().id
        )
        assertEquals(
            listOf("a-2"),
            ProtonConfigImportPolicy.sortProfiles(profiles, ProtonProfileSortOrder.MANUAL, favoritesOnly = true).map { it.id }
        )

        // Toggle favorite + Manual drag reorder preserves every WG tunnel field bit-for-bit
        val starred = ProtonConfigImportPolicy.toggleFavorite(profiles, midMid)
        assertTrue(starred.first { it.id == "m-3" }.isFavorite)

        val reordered = ProtonConfigImportPolicy.reorderManual(
            starred,
            fromKey = ProtonConfigImportPolicy.identityKey(midMid),
            toKey = ProtonConfigImportPolicy.identityKey(oldLegacy)
        )
        assertEquals(listOf("m-3", "z-1", "a-2"), reordered.map { it.id })
        val movedMid = reordered.first { it.id == "m-3" }
        assertEquals(midMid.privateKey, movedMid.privateKey)
        assertEquals(midMid.publicKey, movedMid.publicKey)
        assertEquals(midMid.endpoint, movedMid.endpoint)
        assertEquals(midMid.addressV4, movedMid.addressV4)
        assertEquals(midMid.rawConfig, movedMid.rawConfig)
    }

    @Test
    fun `parser strips UTF-8 BOM and finds duplicates reliably while background Firefox and Proton saves stay allowed`() {
        val kPriv = "gGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG="
        val kPub = "hHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH="
        val bomConf = "\uFEFF" + sampleConf("US-BOM#9", "192.0.2.44:51820", kPriv, kPub)
        val parsed = WireGuardConfigParser.parse(bomConf, fileName = "proton-us-9")
        assertTrue("UTF-8 BOM .conf must parse validly", parsed.isValid())
        assertTrue("Parsed name should keep US-BOM#9, got ${parsed.name}", parsed.name.endsWith("US-BOM#9"))

        val existing = listOf(parsed)
        assertEquals(0, ProtonConfigImportPolicy.findDuplicateIndex(existing, parsed.copy(mtu = 1280)))

        // Background Firefox login/server selection while Proton WireGuard is connected
        val wgConnected = AetherConfig(exitNodeMode = ExitNodeMode.CUSTOM_WG, customWgConfig = parsed)
        val fxSavedWhileConnected = wgConnected.copy(
            firefoxVpnToken = "fx-token-updated",
            firefoxVpnAccount = "user@example.org",
            firefoxVpnCountry = "se"
        )
        assertTrue(
            "Saving Firefox credentials while Proton WG is connected must NOT require disconnect",
            ProtonConfigImportPolicy.isBackgroundCredentialOrProfileSaveAllowed(wgConnected, fxSavedWhileConnected)
        )

        // Control-plane SOCKS resolver on Desktop uses active Layer-1 SOCKS even if Firefox is selected but not logged in yet
        val fxSelected = AetherConfig(exitNodeMode = ExitNodeMode.FIREFOX_VPN, socksPort = "2020")
        assertEquals(2020, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(fxSelected, isDesktopPlatform = true))
        assertEquals(2020, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(fxSelected, isDesktopPlatform = false))
        ActiveProxyProvider.firefoxVpnPort = 10811
        assertEquals(10811, LocalHttpToSocks5Bridge.resolveControlPlaneSocksPort(fxSelected, isDesktopPlatform = false))
    }
}
