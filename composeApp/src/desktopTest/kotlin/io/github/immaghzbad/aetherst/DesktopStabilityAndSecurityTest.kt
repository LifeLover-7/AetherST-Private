package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.core.PsiphonController
import io.github.immaghzbad.aetherst.platform.PlatformContext
import io.github.immaghzbad.aetherst.platform.UninstallCleanup
import io.github.immaghzbad.aetherst.shared.core.AetherProcessRunner
import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import io.github.immaghzbad.aetherst.shared.core.DesktopKillSwitch
import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.TunHelper
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.data.PingRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.AetherIpMode
import io.github.immaghzbad.aetherst.shared.model.AetherProtocol
import io.github.immaghzbad.aetherst.shared.model.AetherScanMode
import io.github.immaghzbad.aetherst.shared.model.ConnectionMode
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.model.MasqueHttpVersion
import io.github.immaghzbad.aetherst.shared.model.ProbeStatus
import io.github.immaghzbad.aetherst.shared.model.ProtocolDescriptor
import io.github.immaghzbad.aetherst.shared.model.ProtocolProbeResult
import io.github.immaghzbad.aetherst.shared.model.ProtocolProbeStage
import io.github.immaghzbad.aetherst.shared.model.ProtocolRegistry
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking

/**
 * Security, Kill Switch hardening, Android regression parity, and routing/QUIC/MTU audit tests.
 */
class DesktopStabilityAndSecurityTest {

    private lateinit var tempDir: File
    private val json = Json { ignoreUnknownKeys = true }

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("aetherst-desktop-hardening-").toFile()
        LogRepository.clear()
        PsiphonController.resetNoticeStateForTest()
    }

    @After
    fun tearDown() {
        PsiphonController.resetNoticeStateForTest()
        tempDir.deleteRecursively()
    }

    private fun reservePort(): Int = ServerSocket(0).use { it.localPort }

    private fun assertValidPowerShellSyntax(vararg scripts: Pair<String, String>) {
        val parseCommands = scripts.mapIndexed { idx, (name, content) ->
            val file = File(tempDir, name).apply { writeText(content, Charsets.UTF_8) }
            val escaped = file.absolutePath.replace("'", "''")
            "\$e$idx = \$null; [System.Management.Automation.Language.Parser]::ParseFile('$escaped', [ref]\$null, [ref]\$e$idx) | Out-Null; " +
                "if (\$e$idx -and \$e$idx.Count -gt 0) { Write-Error (\"$name syntax error: \" + (\$e$idx | Out-String)); exit 1 }"
        }.joinToString("; ")

        val proc = ProcessBuilder("powershell", "-NoProfile", "-Command", parseCommands)
            .redirectErrorStream(true)
            .start()
        assertTrue("PowerShell parser timed out", proc.waitFor(10, TimeUnit.SECONDS))
        val output = proc.inputStream.bufferedReader().readText()
        assertEquals("Generated PowerShell has syntax errors:\n$output", 0, proc.exitValue())
    }

    private fun assertValidSingBoxConfig(singBoxPath: String, fileName: String, jsonContent: String) {
        val cfgFile = File(tempDir, fileName).apply { writeText(jsonContent, Charsets.UTF_8) }
        val err = DesktopRoutingManager.runSingBoxCheck(singBoxPath, cfgFile, tempDir)
        assertNull("sing-box check failed for $fileName: $err", err)
    }

    @Test
    fun `desktop kill switch enforces atomic state os mutex rollback and post-tun allow verification`() {
        val coreAether = File(tempDir, "aether.exe").apply { writeText("stub") }.absolutePath
        val coreSingBox = File(tempDir, "sing-box.exe").apply { writeText("stub") }.absolutePath
        val bypassApp = File(tempDir, "bank-app.exe").apply { writeText("stub") }.absolutePath

        val enableNonStrict = DesktopKillSwitch.buildEnableScript(
            dataDir = tempDir,
            mode = ConnectionMode.TUNNEL,
            tunName = TunHelper.TUN_NAME,
            coreExes = setOf(coreAether, coreSingBox),
            bypassExes = setOf(bypassApp),
            strict = false
        )
        val enableStrict = DesktopKillSwitch.buildEnableScript(
            dataDir = tempDir,
            mode = ConnectionMode.TUNNEL,
            tunName = TunHelper.TUN_NAME,
            coreExes = setOf(coreAether, coreSingBox),
            bypassExes = setOf(bypassApp),
            strict = true
        )
        val allowTunPs = DesktopKillSwitch.buildAllowTunScript(TunHelper.TUN_NAME)
        val disablePs = DesktopKillSwitch.buildDisableScript(tempDir)

        assertTrue(enableNonStrict.contains("Global\\AetherST_Firewall_Lock"))
        assertTrue(enableNonStrict.contains("DefaultOutboundAction Block"))
        assertTrue(enableNonStrict.contains("PolicyStore PersistentStore"))
        assertTrue(enableNonStrict.contains("KILLSWITCH_ROLLBACK"))
        assertTrue(enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_Loopback4"))
        assertTrue(enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_LAN4"))
        assertTrue(enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_DHCP"))
        assertFalse("Allow_TunSubnet broad IP rule must not be emitted", enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_TunSubnet"))
        assertTrue(enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_Core_"))
        assertTrue("Non-strict should permit bypass exe", enableNonStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_Bypass_"))
        assertFalse("Strict Kill Switch MUST NOT emit Allow_Bypass rules", enableStrict.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_Bypass_"))

        assertTrue(allowTunPs.contains("Get-NetAdapter -Name '${TunHelper.TUN_NAME}'"))
        assertTrue(allowTunPs.contains("${DesktopKillSwitch.RULE_PREFIX}Allow_TUN"))
        assertTrue(allowTunPs.contains("KILLSWITCH_TUN_ALLOWED"))

        assertTrue(disablePs.contains("validNoBlock = @('Allow', 'NotConfigured')"))
        assertTrue(disablePs.contains("PolicyStore PersistentStore"))
        assertTrue(disablePs.contains("Remove-NetFirewallRule"))
        assertTrue(disablePs.contains("KILLSWITCH_DISABLED"))

        assertValidPowerShellSyntax(
            "ks-enable-nonstrict.ps1" to enableNonStrict,
            "ks-enable-strict.ps1" to enableStrict,
            "ks-allow-tun.ps1" to allowTunPs,
            "ks-disable.ps1" to disablePs
        )
    }

    @Test
    fun `kill switch safely clamps malformed corrupted and Block backup states unless marked preExistingBlock`() {
        val stateFile = File(tempDir, DesktopKillSwitch.STATE_FILE)

        // 1. Corrupt/truncated JSON returns null (fallback NotConfigured)
        stateFile.writeText("{corrupted-json-crash")
        assertNull(DesktopKillSwitch.parsePersistedState(tempDir))
        assertTrue(DesktopKillSwitch.hasPersistedState(tempDir))

        // 2. JSON containing "Block" WITHOUT explicit PreExistingBlock MUST clamp to "NotConfigured"
        stateFile.writeText("""{"active":true,"domainDefault":"Block","privateDefault":"","publicDefault":"Bogus","strict":true}""")
        val parsed = DesktopKillSwitch.parsePersistedState(tempDir)
        assertNotNull(parsed)
        assertEquals("NotConfigured", parsed!!.domainDefault)
        assertEquals("NotConfigured", parsed.privateDefault)
        assertEquals("NotConfigured", parsed.publicDefault)

        // 3. Genuine PreExistingBlock recorded on clean machine IS faithfully restored
        stateFile.writeText("""{"active":true,"domainDefault":"Block","domainPreExistingBlock":true,"privateDefault":"Block","privatePreExistingBlock":false,"publicDefault":"Allow","publicPreExistingBlock":false}""")
        val preBlockParsed = DesktopKillSwitch.parsePersistedState(tempDir)!!
        assertEquals("Block", preBlockParsed.domainDefault)
        assertEquals("NotConfigured", preBlockParsed.privateDefault)
        assertEquals("Allow", preBlockParsed.publicDefault)

        // 4. Temp state file triggers crash recovery detection
        stateFile.delete()
        File(tempDir, "${DesktopKillSwitch.STATE_FILE}.tmp").writeText("{partial")
        assertTrue(DesktopKillSwitch.hasPersistedState(tempDir))
    }

    @Test
    fun `kill switch and tun helper tolerate concurrent multi-thread invocations without corruption`() {
        val pool = Executors.newFixedThreadPool(4)
        val latch = CountDownLatch(12)
        val errors = AtomicInteger(0)
        val fakeHev = File(tempDir, "hev-socks5-tunnel.exe").apply { writeText("stub") }.absolutePath

        repeat(12) { idx ->
            pool.submit {
                try {
                    DesktopKillSwitch.writeDisableScript(tempDir)
                    TunHelper.writeParams(
                        socksTargetPort = 2020 + idx,
                        dataDir = tempDir,
                        mtu = 1280,
                        hevExePath = fakeHev
                    )
                    TunHelper.writeHelperScript(tempDir)
                    TunHelper.writeCleanupScript(tempDir)
                } catch (_: Throwable) {
                    errors.incrementAndGet()
                } finally {
                    latch.countDown()
                }
            }
        }
        assertTrue("Concurrent tasks timed out", latch.await(10, TimeUnit.SECONDS))
        pool.shutdownNow()
        assertEquals("Concurrent script/state writes threw exceptions", 0, errors.get())
        assertTrue(File(tempDir, "killswitch-disable.ps1").isFile)
        assertTrue(File(tempDir, "tun-helper.ps1").isFile)
        assertTrue(File(tempDir, "tun-cleanup.ps1").isFile)
    }

    @Test
    fun `tun helper removes cloudflare leak excludes public resolvers binds mapdns restores dns and uses utf8 logs`() {
        val fakeHev = File(tempDir, "hev-socks5-tunnel.exe").apply { writeText("stub") }.absolutePath
        File(tempDir, "aether-active-endpoint.txt").writeText("162.159.192.7:2408\n127.0.0.1:2020\n198.18.0.2:53\n1.1.1.1:53")
        File(tempDir, "wgcf.toml").writeText("""assigned_endpoint = "188.114.98.5:2408"""")

        val endpoints = TunHelper.collectEndpointIps(tempDir, listOf("8.8.8.8:53", "invalid"))
        assertTrue(endpoints.contains("162.159.192.7"))
        assertTrue(endpoints.contains("188.114.98.5"))
        assertFalse("Public resolver 1.1.1.1 must never receive direct physical bypass", endpoints.contains("1.1.1.1"))
        assertFalse("Public resolver 8.8.8.8 must never receive direct physical bypass", endpoints.contains("8.8.8.8"))
        assertFalse(endpoints.contains("127.0.0.1"))
        assertFalse(endpoints.contains("198.18.0.2"))

        TunHelper.writeParams(
            socksTargetPort = 2020,
            dataDir = tempDir,
            mtu = 1280,
            bypassExes = emptySet(),
            blockedExes = emptySet(),
            tunnelAllApps = true,
            directIps = emptyList(),
            hevExePath = fakeHev,
            coreExes = setOf(fakeHev),
            extraEndpointIps = endpoints,
            blockIpv6 = true
        )
        TunHelper.writeHelperScript(tempDir)
        TunHelper.writeCleanupScript(tempDir)

        val helperText = File(tempDir, "tun-helper.ps1").readText(Charsets.UTF_8)
        val cleanupText = File(tempDir, "tun-cleanup.ps1").readText(Charsets.UTF_8)

        assertFalse(helperText.contains("\$cfRanges"))
        assertFalse(helperText.contains("route add 172.64.0.0"))
        assertFalse(helperText.contains("Out-File \$logFile"))
        assertTrue(helperText.contains("UTF8Encoding]::new(\$false)") && helperText.contains("AppendAllText"))
        assertTrue(helperText.contains("-ServerAddresses \$params.dnsFake"))
        assertTrue(helperText.contains("isDhcpV4"))
        assertTrue(helperText.contains("dnsBackups"))
        assertTrue(helperText.contains("Get-NetAdapter -Name \$params.tunName"))
        assertTrue(helperText.contains("AetherST_Block_IPv6") && helperText.contains("-Profile Any"))

        assertTrue(cleanupText.contains("dnsBackups") && cleanupText.contains("ResetServerAddresses"))
        assertTrue(cleanupText.contains("isDhcpV4 -eq \$true"))
        assertFalse("198.18.0.2 sweep must run unconditionally after state restore", cleanupText.contains("if (-not \$restoredFromState)"))
        assertTrue(cleanupText.contains("AetherST_Block_IPv6"))

        assertValidPowerShellSyntax(
            "tun-helper-parsed.ps1" to helperText,
            "tun-cleanup-parsed.ps1" to cleanupText
        )
    }

    @Test
    fun `desktop routing applies surgical quic policy avoids dns local loop in tun and validates sing-box 1_14_4`() {
        val singBox = DesktopBinaryManager().prepareBinary("sing-box")
        val bundle = DesktopRoutingManager.resolveSrsBundle(tempDir)
        val clashPort = reservePort()

        // Surgical QUIC policy checks
        assertFalse(
            "Plain WireGuard (1280 MTU) should keep QUIC intact",
            DesktopRoutingManager.shouldRejectQuicUdp443(
                AetherConfig(protocol = AetherProtocol.WG, exitNodeMode = ExitNodeMode.DIRECT)
            )
        )
        assertFalse(
            "MASQUE H3 (1280 MTU) should keep QUIC intact",
            DesktopRoutingManager.shouldRejectQuicUdp443(
                AetherConfig(protocol = AetherProtocol.MASQUE, httpVersion = MasqueHttpVersion.H3, exitNodeMode = ExitNodeMode.DIRECT)
            )
        )
        assertTrue(
            "Proton WireGuard double-hop (1120 MTU < 1200 RFC9000) should reject QUIC UDP/443",
            DesktopRoutingManager.shouldRejectQuicUdp443(
                AetherConfig(protocol = AetherProtocol.WG, exitNodeMode = ExitNodeMode.CUSTOM_WG)
            )
        )
        assertTrue(
            "TCP-only Psiphon exit should reject QUIC UDP/443",
            DesktopRoutingManager.shouldRejectQuicUdp443(
                AetherConfig(protocol = AetherProtocol.WG, exitNodeMode = ExitNodeMode.PSIPHON_POOL)
            )
        )
        assertTrue(
            "TCP-only MASQUE H2 primary should reject QUIC UDP/443",
            DesktopRoutingManager.shouldRejectQuicUdp443(
                AetherConfig(protocol = AetherProtocol.MASQUE, httpVersion = MasqueHttpVersion.H2, exitNodeMode = ExitNodeMode.DIRECT)
            )
        )

        // When bindInterface != null (TUN mode) and directDnsServer == null, dns-direct MUST NOT be "local" (avoid 198.18.0.2 loop!)
        val noPhysicalDnsTunCfg = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = reservePort(),
            routerHttpPort = reservePort(),
            upstreamSocksPort = reservePort(),
            srsBundle = bundle,
            bypassIran = true,
            userRules = emptyList(),
            bindInterface = "Wi-Fi",
            forceIpv4TunnelDns = true,
            directDnsServer = null,
            rejectQuicUdp443 = true,
            rejectAllNonDnsUdp = false
        )
        val noDnsRoot = json.parseToJsonElement(noPhysicalDnsTunCfg).jsonObject
        val noDnsServers = noDnsRoot["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertEquals("tcp", noDnsServers["dns-direct"]?.jsonObject?.get("type")?.jsonPrimitive?.content)
        assertEquals("tunnel-out", noDnsServers["dns-direct"]?.jsonObject?.get("detour")?.jsonPrimitive?.content)
        assertEquals("dns-tunnel", noDnsRoot["route"]!!.jsonObject["default_domain_resolver"]?.jsonPrimitive?.content)
        assertValidSingBoxConfig(singBox, "router-tun-no-direct-dns.json", noPhysicalDnsTunCfg)

        // With physical IPv4 DNS discovered
        val hardenedCfg = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = reservePort(),
            routerHttpPort = reservePort(),
            upstreamSocksPort = reservePort(),
            srsBundle = bundle,
            bypassIran = true,
            userRules = listOf(
                RoutingRule("cloudflare.com", RoutingMode.TUNNEL),
                RoutingRule("digikala.com", RoutingMode.DIRECT)
            ),
            bindInterface = null,
            logLevel = "warn",
            clashApiPort = clashPort,
            preferIpv4OnlyDirect = true,
            forceIpv4TunnelDns = true,
            directDnsServer = "192.168.1.1",
            rejectQuicUdp443 = true,
            rejectAllNonDnsUdp = true
        )
        val root = json.parseToJsonElement(hardenedCfg).jsonObject
        assertEquals("ipv4_only", root["dns"]!!.jsonObject["strategy"]?.jsonPrimitive?.content)
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertEquals("udp", dnsServers["dns-direct"]?.jsonObject?.get("type")?.jsonPrimitive?.content)
        assertEquals("192.168.1.1", dnsServers["dns-direct"]?.jsonObject?.get("server")?.jsonPrimitive?.content)
        assertEquals("direct-wan", dnsServers["dns-direct"]?.jsonObject?.get("detour")?.jsonPrimitive?.content)
        assertEquals("127.0.0.1:$clashPort", root["experimental"]?.jsonObject?.get("clash_api")?.jsonObject?.get("external_controller")?.jsonPrimitive?.content)
        assertValidSingBoxConfig(singBox, "router-hardened.json", hardenedCfg)
    }

    @Test
    fun `psiphon json notice parser rejects zero tunnels and captures active count and errors`() {
        PsiphonController.parsePsiphonOutput(null, """{"noticeType":"ListeningSocksProxyPort","data":{"port":41080}}""")
        assertEquals(41080, PsiphonController.getPort())

        PsiphonController.parsePsiphonOutput(null, """{"noticeType":"Tunnels","data":{"count":0}}""")
        assertFalse(PsiphonController.isTunnelStateConnected())
        assertEquals(0, PsiphonController.currentTunnelCount())

        PsiphonController.parsePsiphonOutput(null, """{"noticeType":"UpstreamProxyError","data":{"message":"socks5 connect refused"}}""")
        assertTrue(PsiphonController.getLastError()?.contains("socks5 connect refused") == true)

        PsiphonController.parsePsiphonOutput(null, """{"noticeType":"Tunnels","data":{"count":1}}""")
        assertTrue(PsiphonController.isTunnelStateConnected())
        assertEquals(1, PsiphonController.currentTunnelCount())

        PsiphonController.parsePsiphonOutput(null, """{"noticeType":"Tunnels","data":{"count":0}}""")
        assertFalse(PsiphonController.isTunnelStateConnected())
    }

    @Test
    fun `wireguard exit tunnel isolates desktop ipv4 hardening from android dual-stack behavior`() {
        val singBox = DesktopBinaryManager().prepareBinary("sing-box")
        val privKey = "A".repeat(43) + "="
        val pubKey = "B".repeat(43) + "="
        val psk = "C".repeat(43) + "="

        val dualWg = CustomWireGuardConfig(
            id = "test-dual-wg",
            name = "Test Proton Dual",
            privateKey = privKey,
            publicKey = pubKey,
            presharedKey = psk,
            addressV4 = "10.2.0.2/32",
            addressV6 = "fc00:bbbb::2/128",
            dns = "10.2.0.1",
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU,
            endpoint = "149.34.244.142:51820",
            allowedIpsV4 = "0.0.0.0/0",
            allowedIpsV6 = "::/0"
        )
        val warp = WireGuardExitTunnel.WarpIdentity(
            deviceId = "dev-test",
            accessToken = "tok-test",
            endpoint = "162.159.192.1",
            port = 2408,
            ipv4 = "172.16.0.2",
            ipv6 = "2606:4700:110::2",
            privateKey = privKey,
            publicKey = pubKey,
            clientId = "AAAA",
            reserved = listOf(0, 0, 0)
        )

        val desktopIpv4 = WireGuardExitTunnel(
            config = dualWg,
            primarySocksPort = 2020,
            localListenPort = reservePort(),
            forceIpv4ExitDns = true
        )
        val method1a = desktopIpv4.buildSingBoxBridgedProtonConfig(
            listenPort = reservePort(), bridgeHost = "127.0.0.1", bridgePort = reservePort(),
            v4 = dualWg.addressV4, v6 = dualWg.addressV6, privateKey = privKey, publicKey = pubKey,
            presharedKey = psk, allowedIpsV4 = dualWg.allowedIpsV4, allowedIpsV6 = dualWg.allowedIpsV6,
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU
        )
        val method1b = desktopIpv4.buildSingBoxSocksDetourConfig(
            listenPort = reservePort(), primarySocksHost = "127.0.0.1", primarySocksPort = 2020,
            endpointHost = "149.34.244.142", endpointPort = 51820, v4 = dualWg.addressV4, v6 = dualWg.addressV6,
            privateKey = privKey, publicKey = pubKey, presharedKey = psk,
            allowedIpsV4 = dualWg.allowedIpsV4, allowedIpsV6 = dualWg.allowedIpsV6,
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU
        )
        val method3 = desktopIpv4.buildSingBoxConfig(
            listenPort = reservePort(), endpointHost = "149.34.244.142", endpointPort = 51820,
            v4 = dualWg.addressV4, v6 = dualWg.addressV6, privateKey = privKey, publicKey = pubKey,
            presharedKey = psk, allowedIpsV4 = dualWg.allowedIpsV4, allowedIpsV6 = dualWg.allowedIpsV6,
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU, warpIdentity = warp, includeTunInbound = false
        )

        for ((name, cfg) in listOf("m1a" to method1a, "m1b" to method1b, "m3" to method3)) {
            val root = json.parseToJsonElement(cfg).jsonObject
            assertEquals("ipv4_only", root["dns"]?.jsonObject?.get("strategy")?.jsonPrimitive?.content)
            assertFalse("$name must strip IPv6 address", cfg.contains("fc00:bbbb::2"))
            assertFalse("$name must strip ::/0 allowed route", cfg.contains("::/0"))
            assertValidSingBoxConfig(singBox, "wg-ipv4-$name.json", cfg)
        }

        // Regression test for Android: forceIpv4ExitDns=false MUST keep identical dual-stack config even at mtu=1120
        val androidParity = WireGuardExitTunnel(
            config = dualWg,
            primarySocksPort = 2020,
            localListenPort = reservePort(),
            forceIpv4ExitDns = false
        )
        val androidCfg = androidParity.buildSingBoxBridgedProtonConfig(
            listenPort = reservePort(), bridgeHost = "127.0.0.1", bridgePort = reservePort(),
            v4 = dualWg.addressV4, v6 = dualWg.addressV6, privateKey = privKey, publicKey = pubKey,
            presharedKey = psk, allowedIpsV4 = dualWg.allowedIpsV4, allowedIpsV6 = dualWg.allowedIpsV6,
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU
        )
        val androidRoot = json.parseToJsonElement(androidCfg).jsonObject
        assertTrue("Android dual-stack must retain IPv6 address even at mtu=1120", androidCfg.contains("fc00:bbbb::2/128"))
        assertTrue("Android dual-stack must retain ::/0 route even at mtu=1120", androidCfg.contains("::/0"))
        assertNull("Android dual-stack must not inject ipv4_only strategy", androidRoot["dns"]?.jsonObject?.get("strategy"))
        assertValidSingBoxConfig(singBox, "wg-android-parity.json", androidCfg)
    }

    @Test
    fun `log repository clear resets persisted logs immediately`() {
        val entries = mutableMapOf<String, String>()
        val fakeSettings = object : io.github.immaghzbad.aetherst.platform.Settings {
            override fun getString(key: String, defaultValue: String): String = entries[key] ?: defaultValue
            override fun putString(key: String, value: String) { entries[key] = value }
            override fun getBoolean(key: String, defaultValue: Boolean): Boolean = defaultValue
            override fun putBoolean(key: String, value: Boolean) {}
            override fun getInt(key: String, defaultValue: Int): Int = defaultValue
            override fun putInt(key: String, value: Int) {}
            override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = defaultValue
            override fun putStringSet(key: String, value: Set<String>) {}
        }
        LogRepository.initialize(fakeSettings)
        LogRepository.i("burst log entry")
        LogRepository.clear()
        assertTrue(LogRepository.logs.value.isEmpty())
    }

    @Test
    fun `uninstall cleanup preserves unhealed killswitch and tun recovery state files`() {
        val ksState = File(tempDir, DesktopKillSwitch.STATE_FILE).apply { writeText("""{"active":true}""") }
        val tunState = File(tempDir, "tun-state.json").apply { writeText("""{"ready":true}""") }
        val ksDisable = File(tempDir, "killswitch-disable.ps1").apply { writeText("# disable") }
        val tunClean = File(tempDir, "tun-cleanup.ps1").apply { writeText("# clean") }
        val otherFile = File(tempDir, "user-logs.txt").apply { writeText("logs") }

        val deletedAll = UninstallCleanup.cleanAllData(tempDir)
        assertFalse("cleanAllData MUST return false when unhealed lock states remain", deletedAll)
        assertTrue(ksState.isFile)
        assertTrue(tunState.isFile)
        assertTrue(ksDisable.isFile)
        assertTrue(tunClean.isFile)
        assertFalse("Non-recovery files may still be cleaned", otherFile.exists())
    }

    @Test
    fun `gool and mim build correct nested flags env vars and ir exit guard`() {
        val runner = AetherProcessRunner(PlatformContext())
        val goolCfg = AetherConfig(
            protocol = AetherProtocol.GOOL,
            goolClassic = false,
            goolNeighborEgress = true,
            scanMode = AetherScanMode.VERIFIED,
            ipMode = AetherIpMode.AUTO,
            httpVersion = MasqueHttpVersion.H2,
            wiwOuter = "162.159.192.1:443",
            wiwInner = "188.114.96.1:2408",
            exitNodeMode = ExitNodeMode.DIRECT
        )
        val (goolCmd, goolEnv) = runner.buildCommandAndEnv(goolCfg, "127.0.0.1:10808", "aether.exe", tempDir)
        assertTrue(goolCmd.contains("--gool"))
        assertTrue(goolCmd.contains("--verified") || (goolCmd.contains("--scan") && goolCmd.contains("verified")))
        assertTrue(goolCmd.contains("-4"))
        assertTrue(goolCmd.contains("--peer") && goolCmd.contains("162.159.192.1:443"))
        assertTrue(goolCmd.contains("--gool-peer") && goolCmd.contains("188.114.96.1:2408"))
        assertTrue(goolCmd.contains("--exit-loc") && goolCmd.contains("!IR"))
        assertEquals("188.114.96.1:2408", goolEnv["AETHER_GOOL_INNER"])
        assertEquals("v4", goolEnv["AETHER_IP"])
        assertEquals("!IR", goolEnv["AETHER_EXIT_LOC"])
        assertEquals("verified", AetherScanMode.STEALTH.cliValue())

        val mimCfg = AetherConfig(
            protocol = AetherProtocol.MIM,
            mimEnabled = true,
            mimScan = true,
            mimOuter = "162.159.192.2:443",
            mimInner = "188.114.97.2:443",
            scanMode = AetherScanMode.BALANCED,
            ipMode = AetherIpMode.AUTO,
            exitNodeMode = ExitNodeMode.CUSTOM_WG
        )
        val (mimCmd, mimEnv) = runner.buildCommandAndEnv(mimCfg, "127.0.0.1:10808", "aether.exe", tempDir)
        assertTrue(mimCmd.contains("--mim"))
        assertTrue(mimCmd.contains("--mim-outer") && mimCmd.contains("162.159.192.2:443"))
        assertTrue(mimCmd.contains("--mim-inner") && mimCmd.contains("188.114.97.2:443"))
        assertFalse("Manual MIM hops must not be wiped by --mim-scan", mimCmd.contains("--mim-scan"))
        assertFalse("Layer-2 exit mode must not apply DIRECT --exit-loc !IR", mimCmd.contains("--exit-loc"))
        assertEquals("mim", mimEnv["AETHER_PROTOCOL"])
        val staleSecs = mimEnv["AETHER_WG_STALE_SECS"]?.toIntOrNull() ?: 0
        assertTrue("Expected AETHER_WG_STALE_SECS >= 90 for nested Proton/MIM stability, got $staleSecs", staleSecs >= 90)
    }

    @Test
    fun `proton wireguard tunnel refuses silent direct fallback when layer-1 socks proxy is unreachable`() {
        val deadSocksPort = reservePort()
        val wgCfg = CustomWireGuardConfig(
            id = "wg-no-bypass",
            name = "Proton-NoBypass",
            privateKey = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            addressV4 = "10.2.0.2/32",
            dns = "10.2.0.1",
            endpoint = "149.34.244.142:51820",
            allowedIpsV4 = "0.0.0.0/0"
        )
        val tunnel = WireGuardExitTunnel(
            config = wgCfg,
            workingDir = tempDir.absolutePath,
            primarySocksHost = "127.0.0.1",
            primarySocksPort = deadSocksPort,
            localListenPort = reservePort(),
            allowDirectWarpFallback = false
        )
        val started = tunnel.start()
        assertFalse("Chained WireGuard MUST fail cleanly instead of bypassing Layer-1", started)
        assertTrue(
            "Expected explicit Layer-1 readiness error, got: ${tunnel.lastErrorMessage}",
            tunnel.lastErrorMessage?.contains("Layer-1 Aether proxy") == true
        )
        assertFalse("Method 3 direct-WARP config must never be written when fallback disabled", File(tempDir, "singbox-wg-w2w.json").exists())
    }

    @Test
    fun `proton wireguard sing-box configs honor internal dns 10_2_0_1 set 6s connect_timeout and validate`() {
        val singBox = DesktopBinaryManager().prepareBinary("sing-box")
        assertTrue("Expected sing-box.exe at $singBox", File(singBox).isFile)

        val ipv4OnlyProton = CustomWireGuardConfig(
            id = "wg-v4-proton",
            name = "Proton-V4",
            privateKey = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            addressV4 = "10.2.0.2/32",
            dns = "10.2.0.1",
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU,
            endpoint = "149.34.244.142:51820",
            allowedIpsV4 = "0.0.0.0/0"
        )
        val tunnel = WireGuardExitTunnel(
            config = ipv4OnlyProton,
            primarySocksHost = "127.0.0.1",
            primarySocksPort = 2020,
            localListenPort = reservePort(),
            forceIpv4ExitDns = false
        )

        val m1a = tunnel.buildSingBoxBridgedProtonConfig(
            listenPort = reservePort(),
            bridgeHost = "127.0.0.1",
            bridgePort = reservePort(),
            v4 = ipv4OnlyProton.addressV4,
            v6 = "",
            privateKey = ipv4OnlyProton.privateKey,
            publicKey = ipv4OnlyProton.publicKey,
            allowedIpsV4 = ipv4OnlyProton.allowedIpsV4,
            allowedIpsV6 = "",
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU,
            dnsServers = ipv4OnlyProton.dns
        )
        val m1b = tunnel.buildSingBoxSocksDetourConfig(
            listenPort = reservePort(),
            primarySocksHost = "127.0.0.1",
            primarySocksPort = 2020,
            endpointHost = "149.34.244.142",
            endpointPort = 51820,
            v4 = ipv4OnlyProton.addressV4,
            v6 = "",
            privateKey = ipv4OnlyProton.privateKey,
            publicKey = ipv4OnlyProton.publicKey,
            allowedIpsV4 = ipv4OnlyProton.allowedIpsV4,
            allowedIpsV6 = "",
            mtu = WireGuardExitTunnel.INNER_WG_SAFE_MTU,
            dnsServers = ipv4OnlyProton.dns
        )

        for ((name, cfg) in listOf("proton-m1a" to m1a, "proton-m1b" to m1b)) {
            val root = json.parseToJsonElement(cfg).jsonObject
            val dns = root["dns"]!!.jsonObject
            assertEquals("ipv4_only", dns["strategy"]?.jsonPrimitive?.content)
            val tags = dns["servers"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
            assertTrue("$name must include Proton UDP DNS server", tags.contains("dns-wg-udp-0"))
            assertTrue("$name must include Proton TCP DNS server", tags.contains("dns-wg-tcp-0"))
            assertTrue("$name must set bounded connect_timeout on endpoints", cfg.contains("\"connect_timeout\": \"6s\""))
            assertEquals("dns-wg-udp-0", root["route"]!!.jsonObject["default_domain_resolver"]?.jsonPrimitive?.content)
            assertValidSingBoxConfig(singBox, "$name.json", cfg)
        }
    }

    @Test
    fun `socks5 udp bridge detects control EOF reassociates transparently and fires unhealthy callback when upstream gone`() {
        val running = AtomicBoolean(true)
        val udpRelay = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val udpPort = udpRelay.localPort
        val udpEchoThread = Thread {
            val buf = ByteArray(1024)
            while (running.get() && !udpRelay.isClosed) {
                val pkt = try { DatagramPacket(buf, buf.size) .also { udpRelay.receive(it) } } catch (_: Exception) { break }
                // Echo back identically (header + payload already shaped as valid SOCKS5 UDP reply for test)
                runCatching { udpRelay.send(DatagramPacket(pkt.data, pkt.offset, pkt.length, pkt.address, pkt.port)) }
            }
        }.apply { isDaemon = true; start() }

        val activeCtrls = java.util.Collections.synchronizedList(mutableListOf<Socket>())
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val socksPort = server.localPort
        val associateCount = AtomicInteger(0)

        val acceptThread = Thread {
            while (running.get() && !server.isClosed) {
                val sock = try { server.accept() } catch (_: Exception) { break }
                activeCtrls.add(sock)
                Thread {
                    runCatching {
                        val ins = sock.getInputStream()
                        val out = sock.getOutputStream()
                        val greet = ByteArray(3)
                        if (ins.readNBytes(greet, 0, 3) < 3) return@runCatching
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()
                        val req = ByteArray(10)
                        if (ins.readNBytes(req, 0, 10) < 10) return@runCatching
                        assertEquals("Must request RFC1928 0.0.0.0:0 UDP ASSOCIATE", 3, req[1].toInt())
                        assertEquals("DST.PORT must be 0", 0, req[8].toInt() or req[9].toInt())
                        associateCount.incrementAndGet()
                        out.write(
                            byteArrayOf(
                                0x05, 0x00, 0x00, 0x01,
                                127, 0, 0, 1,
                                ((udpPort ushr 8) and 0xFF).toByte(),
                                (udpPort and 0xFF).toByte()
                            )
                        )
                        out.flush()
                        while (running.get() && !sock.isClosed) {
                            if (ins.read() < 0) break
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        val unhealthyLatch = CountDownLatch(1)
        val unhealthyReasons = java.util.Collections.synchronizedList(mutableListOf<String>())
        val wgCfg = CustomWireGuardConfig(
            id = "wg-bridge-test",
            name = "BridgeTest",
            privateKey = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey = "bBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            addressV4 = "10.2.0.2/32",
            endpoint = "127.0.0.1:51820"
        )
        // Use a reflection-free inner instance via WireGuardExitTunnel helper
        val tunnel = WireGuardExitTunnel(
            config = wgCfg,
            workingDir = tempDir.absolutePath,
            primarySocksHost = "127.0.0.1",
            primarySocksPort = socksPort,
            localListenPort = reservePort(),
            onUnhealthy = { r ->
                unhealthyReasons.add(r)
                unhealthyLatch.countDown()
            }
        )
        val isRunningField = WireGuardExitTunnel::class.java.getDeclaredField("isRunning").apply { isAccessible = true }
        (isRunningField.get(tunnel) as AtomicBoolean).set(true)

        val bridge = tunnel.LocalSocks5UdpBridge(
            socksHost = "127.0.0.1",
            socksPort = socksPort,
            remoteHost = "127.0.0.1",
            remotePort = 51820,
            retryDelaysMs = longArrayOf(30L, 40L)
        )
        try {
            assertTrue(bridge.start())
            assertTrue(bridge.isBridgeHealthy())
            assertFalse("Bidirectional flag must stay false before any UDP roundtrip", bridge.hasBidirectionalTraffic())
            assertEquals(1, associateCount.get())

            // Verify live UDP packet roundtrip through the SOCKS5 UDP relay
            DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { clientSock ->
                clientSock.soTimeout = 2000
                val payload = byteArrayOf(1, 2, 3, 4, 5)
                clientSock.send(DatagramPacket(payload, payload.size, InetSocketAddress("127.0.0.1", bridge.listenPort)))
                val rx = ByteArray(64)
                val rxPkt = DatagramPacket(rx, rx.size)
                clientSock.receive(rxPkt)
                assertEquals(payload.size, rxPkt.length)
            }
            assertTrue("Bidirectional UDP TX+RX must be observed after echo roundtrip", bridge.hasBidirectionalTraffic())

            // Simulate transient Layer-1 restart by dropping first TCP control socket while server still accepts
            synchronized(activeCtrls) { activeCtrls.firstOrNull()?.close() }
            val deadline = System.currentTimeMillis() + 2500L
            while (associateCount.get() < 2 && System.currentTimeMillis() < deadline) {
                Thread.sleep(30)
            }
            assertEquals("Bridge must transparently re-associate on ctrl EOF", 2, associateCount.get())
            assertTrue("Bridge must stay healthy after re-associate", bridge.isBridgeHealthy())
            assertEquals(0, unhealthyLatch.count.let { if (it == 0L) 1 else 0 })

            // Now simulate permanent Layer-1 shutdown -> unhealthy callback must fire instead of silent stall
            running.set(false)
            runCatching { server.close() }
            synchronized(activeCtrls) { activeCtrls.forEach { runCatching { it.close() } } }
            assertTrue("Unhealthy callback should fire when Layer-1 stays down", unhealthyLatch.await(3, TimeUnit.SECONDS))
            assertFalse(bridge.isBridgeHealthy())
            assertTrue(unhealthyReasons.isNotEmpty())
        } finally {
            running.set(false)
            runCatching { bridge.close() }
            runCatching { tunnel.stop() }
            runCatching { server.close() }
            runCatching { udpRelay.close() }
            acceptThread.join(500)
            udpEchoThread.join(500)
        }
    }

    @Test
    fun `ping repository surfaces diagnostic error on refused proxy instead of generic Timeout`() = runBlocking {
        PingRepository.reset()
        val deadPort = reservePort()
        PingRepository.runPing("127.0.0.1", deadPort, useProxy = true, pingUrl = "https://www.gstatic.com/generate_204")
        val state = PingRepository.pingState.value
        assertEquals(-1L, state.ms)
        assertFalse(state.isPinging)
        assertNotNull(state.error)
        assertEquals("Proxy Refused", state.error)
        PingRepository.reset()
    }

    @Test
    fun `routing physical interface parser rejects leaked PowerShell error expressions preventing bad sing-box bind`() {
        val corruptedOutput = listOf(
            "+     Write-Output \$(\$r.InterfaceAlias)|\$(\$r.NextHop)|\$(\$dns)|\$has6",
            "+     ~",
            "    + CategoryInfo : ParserError",
            "BadIP|not_an_ip|8.8.8.8|0"
        )
        val rejected = DesktopRoutingManager.parsePhysicalInterfaceLines(corruptedOutput)
        assertEquals("", rejected.interfaceAlias)
        assertEquals("", rejected.gateway)

        val recovered = DesktopRoutingManager.parsePhysicalInterfaceLines(
            corruptedOutput + "Wi-Fi|192.168.1.1|192.168.1.1|1"
        )
        assertEquals("Wi-Fi", recovered.interfaceAlias)
        assertEquals("192.168.1.1", recovered.gateway)
        assertEquals("192.168.1.1", recovered.primaryDns)
        assertTrue(recovered.hasIpv6DefaultRoute)
    }

    @Test
    fun `tun helper emits udp associative mode and stages tun-state before blocking routes`() {
        val hevYml = TunHelper.buildHevConfig(targetPort = 10802, mtu = 1280, udpMode = "off")
        assertTrue("Desktop hev config must always specify `udp: udp` to avoid cmd=5 error", hevYml.contains("udp: udp"))
        assertTrue(hevYml.contains("port: 10802"))

        val fakeHev = File(tempDir, "hev-socks5-tunnel.exe").apply { writeText("stub") }.absolutePath
        TunHelper.writeParams(
            socksTargetPort = 10802,
            dataDir = tempDir,
            mtu = 1280,
            hevExePath = fakeHev,
            extraEndpointIps = listOf("162.159.192.7"),
            blockIpv6 = true
        )
        TunHelper.writeHelperScript(tempDir)
        TunHelper.writeCleanupScript(tempDir)

        val helperFile = File(tempDir, "tun-helper.ps1")
        val cleanupFile = File(tempDir, "tun-cleanup.ps1")
        val helperText = helperFile.readText(Charsets.UTF_8)

        val initIdx = helperText.indexOf("Write-TunState @{ ready = \$false; stage = \"starting\"")
        val hevIdx = helperText.indexOf("stage = \"hev_started\"")
        val addRoutesIdx = helperText.lastIndexOf("Add-TunRoutes")
        assertTrue("Expected early Write-TunState 'starting' call", initIdx >= 0)
        assertTrue("Expected Write-TunState 'hev_started' call after starting", hevIdx > initIdx)
        assertTrue("Expected Add-TunRoutes call after hev_started & bypass setup", addRoutesIdx > hevIdx)
        assertTrue("Expected chunked Add-BatchRoutes helper", helperText.contains("Add-BatchRoutes"))

        if (System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
            listOf(helperFile, cleanupFile).forEach { script ->
                val psCmd = "\$e = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile('${script.absolutePath.replace("'", "''")}', [ref]\$null, [ref]\$e); if (\$e -and \$e.Count -gt 0) { \$e | ForEach-Object { Write-Error \$_.Message }; exit 2 }"
                val encoded = java.util.Base64.getEncoder().encodeToString(psCmd.toByteArray(Charsets.UTF_16LE))
                val proc = ProcessBuilder("powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
                    .redirectErrorStream(true)
                    .start()
                assertTrue(proc.waitFor(10, TimeUnit.SECONDS))
                val out = proc.inputStream.bufferedReader().readText()
                assertEquals("PowerShell parser failed for ${script.name}: $out", 0, proc.exitValue())
            }
        }
    }

    @Test
    fun `protocol registry exposes built-in capabilities and dynamically registered protocols`() {
        try {
            ProtocolRegistry.clearCustomRegistrations()
            val primary = ProtocolRegistry.discoverPrimaryProtocols()
            assertTrue(primary.any { it.protocol == AetherProtocol.MASQUE && it.supportsUdp })
            assertTrue(primary.any { it.protocol == AetherProtocol.MIM })
            val zt = primary.first { it.protocol == AetherProtocol.ZERO_TRUST }
            assertFalse("Zero Trust requires manual credentials", zt.isConfigAvailable(AetherConfig()))
            assertTrue(zt.isConfigAvailable(AetherConfig(teamName = "myteam", accessEmail = "user@team.com")))

            ProtocolRegistry.registerCustomProtocol(
                ProtocolDescriptor(
                    id = "masque-custom-edge",
                    protocol = AetherProtocol.MASQUE,
                    displayName = "MASQUE Custom Edge",
                    supportsUdp = true,
                    requiresManualConfig = false,
                    defaultPort = 8443,
                    isConfigAvailable = { true }
                )
            )
            val updated = ProtocolRegistry.discoverPrimaryProtocols()
            assertTrue(updated.any { it.id == "masque-custom-edge" && it.defaultPort == 8443 })

            val exitModes = ProtocolRegistry.discoverExitModes()
            assertTrue(exitModes.any { it.mode == ExitNodeMode.CUSTOM_WG })
            assertTrue(exitModes.any { it.mode == ExitNodeMode.FIREFOX_VPN })

            val probeRes = ProtocolProbeResult(
                protocol = AetherProtocol.WG,
                status = ProbeStatus.FAILED,
                latencyMs = 45L,
                configAvailable = true,
                reachable = true,
                e2eVerified = false,
                stage = ProtocolProbeStage.TRANSPORT_REACHABLE
            )
            assertTrue(probeRes.reachable && !probeRes.e2eVerified)
        } finally {
            ProtocolRegistry.clearCustomRegistrations()
        }
    }
}
