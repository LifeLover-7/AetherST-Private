package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.PlatformProcess
import io.github.immaghzbad.aetherst.shared.core.TunHelper
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class DesktopIranRoutingTest {

    private lateinit var tempDir: File
    private var routerProcess: PlatformProcess? = null
    private val capturedRouterLogs = Collections.synchronizedList(mutableListOf<String>())
    private var logPumpThread: Thread? = null

    private var mockTunnelServer: ServerSocket? = null
    private var mockTunnelThread: Thread? = null
    private val mockTunnelRunning = AtomicBoolean(false)
    private val tunneledTargets = Collections.synchronizedList(mutableListOf<String>())

    private var localEchoServer: ServerSocket? = null
    private var localEchoThread: Thread? = null
    private val localEchoRunning = AtomicBoolean(false)

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("aetherst-stage2-routing-").toFile()
        LogRepository.clear()
        capturedRouterLogs.clear()
        tunneledTargets.clear()
    }

    @After
    fun tearDown() {
        runCatching { routerProcess?.destroy() }
        routerProcess = null
        runCatching { logPumpThread?.interrupt() }
        logPumpThread = null
        mockTunnelRunning.set(false)
        runCatching { mockTunnelServer?.close() }
        mockTunnelServer = null
        runCatching { mockTunnelThread?.interrupt() }
        localEchoRunning.set(false)
        runCatching { localEchoServer?.close() }
        localEchoServer = null
        runCatching { localEchoThread?.interrupt() }
        tempDir.deleteRecursively()
    }

    private fun reservePort(): Int = ServerSocket(0).use { it.localPort }

    private fun startMockTunnelSocks5(): Int {
        val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        mockTunnelServer = ss
        mockTunnelRunning.set(true)
        mockTunnelThread = Thread({
            while (mockTunnelRunning.get()) {
                val client = try { ss.accept() } catch (_: Exception) { break }
                Thread {
                    client.use { sock ->
                        runCatching {
                            sock.soTimeout = 3000
                            val ins = sock.getInputStream()
                            val outs = sock.getOutputStream()
                            val greet = ByteArray(2)
                            if (readFully(ins, greet) < 2) return@runCatching
                            val nMethods = greet[1].toInt() and 0xFF
                            if (nMethods > 0) readFully(ins, ByteArray(nMethods))
                            outs.write(byteArrayOf(0x05, 0x00))
                            outs.flush()

                            val reqHdr = ByteArray(4)
                            if (readFully(ins, reqHdr) < 4) return@runCatching
                            val atyp = reqHdr[3].toInt() and 0xFF
                            val destHost = when (atyp) {
                                0x01 -> {
                                    val ip = ByteArray(4)
                                    readFully(ins, ip)
                                    InetAddress.getByAddress(ip).hostAddress
                                }
                                0x04 -> {
                                    val ip = ByteArray(16)
                                    readFully(ins, ip)
                                    InetAddress.getByAddress(ip).hostAddress
                                }
                                0x03 -> {
                                    val len = ins.read()
                                    val dom = ByteArray(len)
                                    readFully(ins, dom)
                                    String(dom, Charsets.UTF_8)
                                }
                                else -> "unknown"
                            }
                            val pBytes = ByteArray(2)
                            readFully(ins, pBytes)
                            val destPort = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
                            tunneledTargets.add("$destHost:$destPort")

                            outs.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                            outs.flush()

                            val buf = ByteArray(512)
                            runCatching { ins.read(buf) }
                            val body = "VIA=TUNNEL;TARGET=$destHost:$destPort"
                            val http = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                            outs.write(http.toByteArray(Charsets.UTF_8))
                            outs.flush()
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }, "MockTunnelSocks5").apply { isDaemon = true; start() }
        return ss.localPort
    }

    private fun startLocalEchoServer(): Int {
        val ss = ServerSocket(0, 20, InetAddress.getByName("127.0.0.1"))
        localEchoServer = ss
        localEchoRunning.set(true)
        localEchoThread = Thread({
            while (localEchoRunning.get()) {
                val client = try { ss.accept() } catch (_: Exception) { break }
                Thread {
                    client.use { sock ->
                        runCatching {
                            sock.soTimeout = 2000
                            val buf = ByteArray(1024)
                            sock.getInputStream().read(buf)
                            val body = "VIA=LOCAL_DIRECT"
                            val http = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                            sock.getOutputStream().write(http.toByteArray(Charsets.UTF_8))
                            sock.getOutputStream().flush()
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }, "LocalDirectEcho").apply { isDaemon = true; start() }
        return ss.localPort
    }

    private fun startLiveRouter(
        mockTunnelPort: Int,
        bypassIran: Boolean = true,
        customRules: List<RoutingRule> = emptyList()
    ): Pair<Int, Int> = runBlocking {
        val singBoxPath = DesktopBinaryManager().prepareBinary("sing-box")
        val srsBundle = DesktopRoutingManager.resolveSrsBundle(tempDir)
        val socksPort = reservePort()
        val httpPort = reservePort()

        val cfgJson = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = socksPort,
            routerHttpPort = httpPort,
            upstreamSocksPort = mockTunnelPort,
            srsBundle = srsBundle,
            bypassIran = bypassIran,
            userRules = customRules,
            bindInterface = null,
            logLevel = "debug"
        )
        val cfgFile = File(tempDir, "router-test.json").apply { writeText(cfgJson, Charsets.UTF_8) }
        val checkErr = DesktopRoutingManager.runSingBoxCheck(singBoxPath, cfgFile, tempDir)
        assertEquals("sing-box check failed: $checkErr", null, checkErr)

        val proc = PlatformProcess()
        val started = proc.start(
            command = listOf(singBoxPath, "run", "-c", cfgFile.absolutePath),
            directory = tempDir.absolutePath,
            env = emptyMap()
        )
        assertTrue("sing-box router process failed to start", started)
        routerProcess = proc

        logPumpThread = Thread({
            try {
                while (proc.isProcessAlive()) {
                    val line = runBlocking { proc.readLine() } ?: break
                    capturedRouterLogs.add(line)
                }
            } catch (_: Exception) {}
        }, "RouterTestLog").apply { isDaemon = true; start() }

        var open = false
        for (i in 1..85) {
            if (isListening("127.0.0.1", socksPort) && isListening("127.0.0.1", httpPort)) {
                open = true
                break
            }
            Thread.sleep(100)
        }
        assertTrue("Router ports $socksPort/$httpPort did not open within 8.5s", open)
        socksPort to httpPort
    }

    private fun dialViaSocks5Domain(proxyPort: Int, host: String, port: Int, firstPayload: ByteArray): String {
        Socket().use { sock ->
            sock.connect(InetSocketAddress("127.0.0.1", proxyPort), 2500)
            sock.soTimeout = 3000
            val out = sock.getOutputStream()
            val ins = sock.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = ByteArray(2)
            assertEquals(2, readFully(ins, greet))
            assertEquals(0x00.toByte(), greet[1])

            val hostBytes = host.toByteArray(Charsets.UTF_8)
            val req = ByteArrayOutputStream()
            req.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()))
            req.write(hostBytes)
            req.write((port ushr 8) and 0xFF)
            req.write(port and 0xFF)
            out.write(req.toByteArray())
            out.flush()

            val rep = ByteArray(10)
            val repRead = runCatching { readFully(ins, rep) }.getOrDefault(0)
            if (repRead < 2 || rep[1] != 0x00.toByte()) {
                return "SOCKS_ERR:${if (repRead >= 2) rep[1].toInt() else -1}"
            }
            if (firstPayload.isNotEmpty()) {
                out.write(firstPayload)
                out.flush()
            }
            return readResponseText(ins)
        }
    }

    private fun dialViaSocks5Ip(proxyPort: Int, ip: InetAddress, port: Int, firstPayload: ByteArray): String {
        Socket().use { sock ->
            sock.connect(InetSocketAddress("127.0.0.1", proxyPort), 2500)
            sock.soTimeout = 1800
            val out = sock.getOutputStream()
            val ins = sock.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = ByteArray(2)
            assertEquals(2, readFully(ins, greet))

            val rawIp = ip.address
            val atyp: Byte = if (rawIp.size == 4) 0x01 else 0x04
            val req = ByteArrayOutputStream()
            req.write(byteArrayOf(0x05, 0x01, 0x00, atyp))
            req.write(rawIp)
            req.write((port ushr 8) and 0xFF)
            req.write(port and 0xFF)
            out.write(req.toByteArray())
            out.flush()

            val rep = ByteArray(10)
            val repRead = runCatching { readFully(ins, rep) }.getOrDefault(0)
            if (repRead < 2 || rep[1] != 0x00.toByte()) {
                return "SOCKS_ERR:${if (repRead >= 2) rep[1].toInt() else -1}"
            }
            if (firstPayload.isNotEmpty()) {
                out.write(firstPayload)
                out.flush()
            }
            return readResponseText(ins)
        }
    }

    private fun sendHttpProxyGet(httpPort: Int, host: String, port: Int): String {
        Socket().use { sock ->
            sock.connect(InetSocketAddress("127.0.0.1", httpPort), 2500)
            sock.soTimeout = 3000
            val req = "GET http://$host:$port/ HTTP/1.1\r\nHost: $host:$port\r\nConnection: close\r\n\r\n"
            sock.getOutputStream().write(req.toByteArray(Charsets.UTF_8))
            sock.getOutputStream().flush()
            return readResponseText(sock.getInputStream())
        }
    }

    private fun readResponseText(ins: InputStream): String {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        try {
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                if (n > 0) baos.write(buf, 0, n)
            }
        } catch (e: Exception) {
            if (baos.size() == 0) return "ERR:${e.message}"
        }
        return if (baos.size() > 0) String(baos.toByteArray(), Charsets.UTF_8) else "EOF"
    }

    private fun buildTlsClientHelloWithSni(sni: String): ByteArray {
        val sniBytes = sni.toByteArray(Charsets.UTF_8)
        val serverNameLen = 1 + 2 + sniBytes.size
        val extSniLen = 2 + serverNameLen
        val extensionsLen = 4 + extSniLen
        val clientHelloBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLen
        val handshakeLen = 1 + 3 + clientHelloBodyLen

        val out = ByteArrayOutputStream()
        // TLS Record Header (Handshake = 0x16, TLS 1.0 = 0x0301)
        out.write(0x16); out.write(0x03); out.write(0x01)
        out.write((handshakeLen ushr 8) and 0xFF); out.write(handshakeLen and 0xFF)
        // ClientHello (0x01)
        out.write(0x01); out.write(0x00)
        out.write((clientHelloBodyLen ushr 8) and 0xFF); out.write(clientHelloBodyLen and 0xFF)
        // TLS 1.2 + 32 random bytes + session id len 0
        out.write(0x03); out.write(0x03)
        repeat(32) { out.write(0x42) }
        out.write(0x00)
        // Cipher suite (TLS_AES_128_GCM_SHA256 = 0x1301)
        out.write(0x00); out.write(0x02); out.write(0x13); out.write(0x01)
        // Compression methods
        out.write(0x01); out.write(0x00)
        // Extensions
        out.write((extensionsLen ushr 8) and 0xFF); out.write(extensionsLen and 0xFF)
        out.write(0x00); out.write(0x00)
        out.write((extSniLen ushr 8) and 0xFF); out.write(extSniLen and 0xFF)
        out.write((serverNameLen ushr 8) and 0xFF); out.write(serverNameLen and 0xFF)
        out.write(0x00)
        out.write((sniBytes.size ushr 8) and 0xFF); out.write(sniBytes.size and 0xFF)
        out.write(sniBytes)
        return out.toByteArray()
    }

    private fun readFully(ins: InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val n = ins.read(buf, off, buf.size - off)
            if (n < 0) return off
            off += n
        }
        return off
    }

    private fun isListening(host: String, port: Int): Boolean =
        runCatching { Socket().use { it.connect(InetSocketAddress(host, port), 200); true } }.getOrDefault(false)

    private fun logsContain(pattern: String): Boolean {
        val deadline = System.currentTimeMillis() + 1200L
        while (System.currentTimeMillis() < deadline) {
            val hit = synchronized(capturedRouterLogs) { capturedRouterLogs.any { it.contains(pattern, ignoreCase = true) } }
            if (hit) return true
            Thread.sleep(60)
        }
        return false
    }

    @Test
    fun `unified sing-box router enforces all five Iran direct, foreign tunnel, LAN, SNI, and custom rules consistently`() {
        val mockTunnelPort = startMockTunnelSocks5()
        val localEchoPort = startLocalEchoServer()
        val customRules = listOf(
            RoutingRule("force-tunnel.ir", RoutingMode.TUNNEL),
            RoutingRule("custom-direct.example", RoutingMode.DIRECT),
            RoutingRule("ads-blocked.example", RoutingMode.BLOCK)
        )
        val (socksPort, httpPort) = startLiveRouter(mockTunnelPort, bypassIran = true, customRules = customRules)

        // 5. LAN / Loopback -> DIRECT & actually reaches local echo over both SOCKS5 and HTTP (parity)
        val localSocksResp = dialViaSocks5Ip(
            socksPort,
            InetAddress.getByName("127.0.0.1"),
            localEchoPort,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".toByteArray()
        )
        assertTrue("Loopback via SOCKS5 failed: $localSocksResp", localSocksResp.contains("VIA=LOCAL_DIRECT"))
        val localHttpResp = sendHttpProxyGet(httpPort, "127.0.0.1", localEchoPort)
        assertTrue("Loopback via HTTP proxy failed: $localHttpResp", localHttpResp.contains("VIA=LOCAL_DIRECT"))

        // Private IPv4 & IPv6 link-local must route DIRECT (never enter mockTunnelServer)
        dialViaSocks5Ip(socksPort, InetAddress.getByName("192.168.254.250"), 19, byteArrayOf())
        dialViaSocks5Ip(socksPort, InetAddress.getByName("10.254.254.250"), 19, byteArrayOf())
        dialViaSocks5Ip(socksPort, InetAddress.getByName("fe80::1"), 19, byteArrayOf())
        assertTrue("Private/LAN IPs must match direct-lan, logs:\n${capturedRouterLogs.joinToString("\n")}",
            logsContain("direct-lan"))
        assertFalse("Private IPv4/IPv6 leaked into tunnel!",
            tunneledTargets.any { it.startsWith("192.168.") || it.startsWith("10.254.") || it.startsWith("127.0.0.1:") || it.startsWith("fe80:") })

        // 1. Iran IPv4 & Iran IPv6 -> DIRECT (use port 19/discard or 80 non-listening or trace match; never enter tunnel)
        tunneledTargets.clear()
        dialViaSocks5Ip(socksPort, InetAddress.getByName("185.143.232.10"), 19, byteArrayOf())
        dialViaSocks5Ip(socksPort, InetAddress.getByName("2a00:1a88::1"), 19, byteArrayOf())
        dialViaSocks5Ip(socksPort, InetAddress.getByName("2001:3040::1"), 19, byteArrayOf())
        assertTrue("Iran IPv4 185.143.232.10 did not match direct-wan:\n${capturedRouterLogs.joinToString("\n")}",
            logsContain("direct-wan") && logsContain("185.143.232.10"))
        assertTrue("Iran IPv6 2a00:1a88::1 / 2001:3040::1 did not log",
            logsContain("2a00:1a88::1") && logsContain("2001:3040::1"))
        assertFalse("Iran IPv4 leaked into tunnel!", tunneledTargets.any { it.startsWith("185.143.232.") })
        assertFalse("Iran IPv6 leaked into tunnel!", tunneledTargets.any { it.startsWith("2a00:1a88:") || it.startsWith("2001:3040:") })

        // 2. Iran domain (.ir, bank, download, CDN) via SNI sniffing behind foreign CDN IP -> DIRECT
        //    (Using unrouted TEST-NET IP 198.51.100.10:443 with TLS ClientHello SNI="digikala.com" & "bankmellat.ir")
        val cdnTestIp = InetAddress.getByName("198.51.100.10")
        dialViaSocks5Ip(socksPort, cdnTestIp, 443, buildTlsClientHelloWithSni("digikala.com"))
        dialViaSocks5Ip(socksPort, cdnTestIp, 443, buildTlsClientHelloWithSni("bankmellat.ir"))
        dialViaSocks5Ip(socksPort, cdnTestIp, 443, buildTlsClientHelloWithSni("soft98.ir"))
        assertTrue("SNI sniff digikala.com should route direct-wan", logsContain("digikala.com"))
        assertTrue("SNI sniff bankmellat.ir should route direct-wan", logsContain("bankmellat.ir"))
        assertFalse("Iran SNI traffic behind CDN leaked into tunnel!",
            tunneledTargets.any { it.contains("digikala.com") || it.contains("bankmellat.ir") || it.contains("soft98.ir") })

        // Same test with domain ATYP=0x03 for bankpasargad.com & par30games.net
        dialViaSocks5Domain(socksPort, "bankpasargad.com", 443, buildTlsClientHelloWithSni("bankpasargad.com"))
        dialViaSocks5Domain(socksPort, "par30games.net", 443, buildTlsClientHelloWithSni("par30games.net"))
        assertFalse("bankpasargad.com / par30games.net leaked into tunnel!",
            tunneledTargets.any { it.contains("bankpasargad.com") || it.contains("par30games.net") })

        // 3. Normal foreign site -> TUNNEL (via both SOCKS5 and HTTP proxy for parity check!)
        val exResp = dialViaSocks5Domain(socksPort, "example.com", 80, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray())
        assertTrue("Foreign example.com via SOCKS5 must traverse tunnel-out, got: $exResp", exResp.contains("VIA=TUNNEL"))
        val ghResp = dialViaSocks5Ip(socksPort, InetAddress.getByName("140.82.121.4"), 443, buildTlsClientHelloWithSni("github.com"))
        assertTrue("GitHub 140.82.121.4 must traverse tunnel-out, got: $ghResp", ghResp.contains("VIA=TUNNEL"))
        val httpForeignResp = sendHttpProxyGet(httpPort, "example.org", 80)
        assertTrue("Foreign example.org via HTTP proxy must traverse tunnel-out, got: $httpForeignResp", httpForeignResp.contains("VIA=TUNNEL"))

        // 4. Blocked foreign services -> TUNNEL (never falsely routed direct)
        for (blockedForeign in listOf("chatgpt.com", "openai.com", "youtube.com", "instagram.com", "telegram.org", "google.com")) {
            val resp = dialViaSocks5Domain(socksPort, blockedForeign, 443, buildTlsClientHelloWithSni(blockedForeign))
            assertTrue("Blocked service $blockedForeign was NOT sent through tunnel! resp=$resp", resp.contains("VIA=TUNNEL"))
        }
        val cfForeignResp = dialViaSocks5Ip(socksPort, InetAddress.getByName("104.16.132.229"), 443, buildTlsClientHelloWithSni("chatgpt.com"))
        assertTrue("ChatGPT on Cloudflare IP must go through tunnel, got: $cfForeignResp", cfForeignResp.contains("VIA=TUNNEL"))

        // 6. Custom user overrides: TUNNEL on force-tunnel.ir, DIRECT on custom-direct.example, BLOCK on ads-blocked.example
        val customTunnelResp = dialViaSocks5Domain(socksPort, "force-tunnel.ir", 443, buildTlsClientHelloWithSni("force-tunnel.ir"))
        assertTrue("Custom TUNNEL rule force-tunnel.ir must override Iran direct! resp=$customTunnelResp", customTunnelResp.contains("VIA=TUNNEL"))

        tunneledTargets.clear()
        dialViaSocks5Domain(socksPort, "ads-blocked.example", 443, buildTlsClientHelloWithSni("ads-blocked.example"))
        assertFalse("Blocked custom domain reached tunnel!", tunneledTargets.any { it.contains("ads-blocked.example") })
        assertTrue("Blocked domain log missing rejection", logsContain("ads-blocked.example"))

        dialViaSocks5Domain(socksPort, "custom-direct.example", 19, byteArrayOf())
        assertFalse("Custom DIRECT domain reached tunnel!", tunneledTargets.any { it.contains("custom-direct.example") })
    }

    @Test
    fun `corrupt SRS update is safely rejected while offline bundled SRS stays intact`() {
        val singBoxPath = DesktopBinaryManager().prepareBinary("sing-box")
        val cacheDir = File(tempDir, "routing").apply { mkdirs() }

        val badAccepted = DesktopRoutingManager.verifyAndPromoteSrsFile(
            singBoxBin = singBoxPath,
            candidateBytes = "NOT_A_VALID_SRS_BINARY_FILE".repeat(200).toByteArray(),
            fileName = "geoip-ir.srs",
            routingDir = cacheDir
        )
        assertFalse("Corrupt SRS candidate must be rejected", badAccepted)
        assertFalse(File(cacheDir, "geoip-ir.srs.verified").exists())

        val bundle = DesktopRoutingManager.resolveSrsBundle(tempDir)
        assertTrue("Offline bundled geoip-ir.srs missing", bundle.geoipIr.isFile && bundle.geoipIr.length() > 5_000L)
        assertTrue("Offline bundled geosite-ir.srs missing", bundle.geositeIr.isFile && bundle.geositeIr.length() > 100_000L)
        assertTrue("Offline bundled iran-direct-custom.srs missing", bundle.iranCustom.isFile && bundle.iranCustom.length() > 500L)
    }

    @Test
    fun `tun helper scripts have zero PowerShell syntax errors and include core exclusions`() {
        val bm = DesktopBinaryManager()
        val aether = bm.prepareBinary("aether")
        val singBox = bm.prepareBinary("sing-box")
        val hev = bm.prepareBinary("hev-socks5-tunnel")

        TunHelper.writeParams(
            socksTargetPort = 2020,
            dataDir = tempDir,
            mtu = 1280,
            bypassExes = emptySet(),
            blockedExes = emptySet(),
            tunnelAllApps = true,
            directIps = listOf("185.143.232.0/22"),
            hevExePath = hev,
            coreExes = setOf(aether, singBox, hev)
        )
        TunHelper.writeHelperScript(tempDir)
        TunHelper.writeCleanupScript(tempDir)

        val paramsText = File(tempDir, "tun-params.json").readText()
        assertTrue("tun-params.json missing coreExes", paramsText.contains("coreExes") && paramsText.contains("aether.exe"))
        assertTrue("tun-params.json missing sing-box.exe core exclusion", paramsText.contains("sing-box.exe"))

        val helperText = File(tempDir, "tun-helper.ps1").readText()
        assertTrue("IPv6 firewall rule should preserve LAN/link-local with 2000::/3", helperText.contains("2000::/3"))
        assertTrue("Core bypass firewall rule missing", helperText.contains("AetherST_CoreBypass_"))

        val parseCheck = ProcessBuilder(
            "powershell", "-NoProfile", "-Command",
            "\$errs = \$null; \$errs2 = \$null; " +
                "[System.Management.Automation.Language.Parser]::ParseFile('${File(tempDir, "tun-helper.ps1").absolutePath.replace("'", "''")}', [ref]\$null, [ref]\$errs) | Out-Null; " +
                "[System.Management.Automation.Language.Parser]::ParseFile('${File(tempDir, "tun-cleanup.ps1").absolutePath.replace("'", "''")}', [ref]\$null, [ref]\$errs2) | Out-Null; " +
                "if (\$errs.Count -gt 0 -or \$errs2.Count -gt 0) { Write-Error (\$errs + \$errs2 | Out-String); exit 1 }"
        ).redirectErrorStream(true).start()
        assertTrue("PowerShell parser timed out after 20s", parseCheck.waitFor(20, TimeUnit.SECONDS))
        val out = parseCheck.inputStream.bufferedReader().readText()
        assertEquals("PowerShell parser reported errors:\n$out", 0, parseCheck.exitValue())
    }
}
