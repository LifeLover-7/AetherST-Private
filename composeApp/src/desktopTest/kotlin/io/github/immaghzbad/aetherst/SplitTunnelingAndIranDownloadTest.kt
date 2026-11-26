package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.LocalHttpProxyServer
import io.github.immaghzbad.aetherst.shared.core.LocalSocksProxyServer
import io.github.immaghzbad.aetherst.shared.core.RoutingEngine
import io.github.immaghzbad.aetherst.shared.core.TunHelper
import io.github.immaghzbad.aetherst.shared.model.RoutingMode
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import io.github.immaghzbad.aetherst.shared.net.BuiltInIranCatalog
import io.github.immaghzbad.aetherst.shared.net.RoutingMatchType
import org.junit.After
import org.junit.Assert.assertArrayEquals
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
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class SplitTunnelingAndIranDownloadTest {

    private lateinit var tempDir: File
    private val cleanupActions = mutableListOf<() -> Unit>()

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("aetherst-phase3-").toFile()
        cleanupActions.clear()
    }

    @After
    fun tearDown() {
        cleanupActions.asReversed().forEach { runCatching { it() } }
        tempDir.deleteRecursively()
    }

    private fun reservePort(): Int = ServerSocket(0).use { it.localPort }

    @Test
    fun `builtin bypassIran routes ir, foxhole 57k domains, and 2k CIDRs direct while respecting overrides and keeping foreign tunneled`() {
        val engine = RoutingEngine(
            rules = listOf(
                RoutingRule("force-tunnel.ir", RoutingMode.TUNNEL),
                RoutingRule("blocked.ir", RoutingMode.BLOCK),
                RoutingRule("127.0.0.1", RoutingMode.DIRECT)
            ),
            bypassIran = true
        )

        assertTrue("BuiltInIranCatalog should load 50,000+ domains", BuiltInIranCatalog.domainCount() >= 50_000)
        assertTrue("BuiltInIranCatalog should load 2,000+ IP CIDRs", BuiltInIranCatalog.cidrCount() >= 2_000)
        assertTrue(engine.hasDomainRules())

        // .ir + domestic non-.ir domains route DIRECT without manual user rules
        val irDecision = engine.resolve("198.51.100.20", 443, "dl2.soft98.ir", null, null)
        assertEquals(RoutingMode.DIRECT, irDecision.mode)
        assertEquals(RoutingMatchType.IRAN_BUILTIN_DOMAIN, irDecision.matchedBy)

        val digiDecision = engine.resolve("198.51.100.21", 443, "www.digikala.com", null, null)
        assertEquals(RoutingMode.DIRECT, digiDecision.mode)

        val bankDecision = engine.resolve("198.51.100.22", 443, null, "bankpasargad.com", null)
        assertEquals(RoutingMode.DIRECT, bankDecision.mode)

        // Iran IPv4 & IPv6 CIDRs route DIRECT even on cold IP connections without domain
        assertEquals(RoutingMode.DIRECT, engine.resolve("185.143.232.10", 443, null, null, null).mode)
        assertEquals(RoutingMode.DIRECT, engine.resolve("2a00:1a88::1", 443, null, null, null).mode)

        // User overrides must take strict precedence over built-in bypassIran
        assertEquals(RoutingMode.TUNNEL, engine.resolve("198.51.100.25", 443, "force-tunnel.ir", null, null).mode)
        assertEquals(RoutingMode.BLOCK, engine.resolve("198.51.100.26", 443, "blocked.ir", null, null).mode)

        // Filtered foreign sites and public foreign IPs MUST stay TUNNEL (never bypass)
        for (foreign in listOf("chatgpt.com", "openai.com", "youtube.com", "instagram.com", "telegram.org", "github.com", "google.com", "proton.me")) {
            val d = engine.resolve("104.16.132.229", 443, foreign, null, null)
            assertEquals("Foreign domain $foreign leaked DIRECT!", RoutingMode.TUNNEL, d.mode)
        }
        assertEquals(RoutingMode.TUNNEL, engine.resolve("8.8.8.8", 443, null, null, null).mode)
    }

    @Test
    fun `direct HTTP and SOCKS downloads handle redirects, Range 206, and large streamed payloads without errors`() {
        val payload = ByteArray(650_000) { i -> ((i * 31 + 7) and 0xFF).toByte() }
        val expectedSha = MessageDigest.getInstance("SHA-256").digest(payload)

        val originServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val serverRunning = AtomicBoolean(true)
        cleanupActions.add { serverRunning.set(false); runCatching { originServer.close() } }
        val originPort = originServer.localPort

        Thread({
            while (serverRunning.get()) {
                val client = try { originServer.accept() } catch (_: Exception) { break }
                Thread {
                    client.use { sock ->
                        runCatching {
                            val ins = sock.getInputStream()
                            val out = sock.getOutputStream()
                            val req = readHttpHeader(ins)
                            val firstLine = req.lineSequence().firstOrNull().orEmpty()
                            when {
                                firstLine.contains(" /redir ") -> {
                                    out.write(
                                        ("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:$originPort/file.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                            .toByteArray(Charsets.US_ASCII)
                                    )
                                }
                                firstLine.contains(" /file.bin ") -> {
                                    val rangeHeader = req.lineSequence().firstOrNull { it.startsWith("Range:", true) }
                                    if (rangeHeader != null && rangeHeader.contains("bytes=1000-1999")) {
                                        val slice = payload.copyOfRange(1000, 2000)
                                        val hdr = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1000-1999/${payload.size}\r\nContent-Length: ${slice.size}\r\nConnection: close\r\n\r\n"
                                        out.write(hdr.toByteArray(Charsets.US_ASCII))
                                        out.write(slice)
                                    } else {
                                        val hdr = "HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                                        out.write(hdr.toByteArray(Charsets.US_ASCII))
                                        var pos = 0
                                        while (pos < payload.size) {
                                            val chunk = minOf(32768, payload.size - pos)
                                            out.write(payload, pos, chunk)
                                            pos += chunk
                                        }
                                    }
                                }
                                else -> {
                                    out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                                }
                            }
                            out.flush()
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }, "MockIranDownloadOrigin").apply { isDaemon = true; start() }

        val deadSocksPort = reservePort()
        val httpProxyPort = reservePort()
        val socksProxyPort = reservePort()
        val routingEngine = RoutingEngine(
            rules = listOf(RoutingRule("127.0.0.1", RoutingMode.DIRECT)),
            bypassIran = true
        )
        val httpProxy = LocalHttpProxyServer(
            listenHost = "127.0.0.1",
            listenPort = httpProxyPort,
            targetHost = "127.0.0.1",
            targetPort = deadSocksPort,
            routingEngine = routingEngine
        ).apply { start() }
        val socksProxy = LocalSocksProxyServer(
            listenHost = "127.0.0.1",
            listenPort = socksProxyPort,
            targetHost = "127.0.0.1",
            targetPort = deadSocksPort,
            routingEngine = routingEngine
        ).apply { start() }
        cleanupActions.add { httpProxy.stop(); socksProxy.stop() }
        Thread.sleep(200)

        // 1. 302 redirect header preserved via plain HTTP DIRECT relay
        val redirRaw = sendRawHttpViaProxy(httpProxyPort, "GET http://127.0.0.1:$originPort/redir HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nConnection: close\r\n\r\n")
        val redirText = String(redirRaw, Charsets.US_ASCII)
        assertTrue("Expected 302 Location intact, got:\n$redirText", redirText.contains("302 Found") && redirText.contains("Location: http://127.0.0.1:$originPort/file.bin"))

        // 2. Range 206 Partial Content resume check
        val rangeRaw = sendRawHttpViaProxy(httpProxyPort, "GET http://127.0.0.1:$originPort/file.bin HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nRange: bytes=1000-1999\r\nConnection: close\r\n\r\n")
        val (rangeHdr, rangeBody) = splitHttpResponse(rangeRaw)
        assertTrue("Expected 206 Partial Content, got: $rangeHdr", rangeHdr.contains("206 Partial Content"))
        assertArrayEquals(payload.copyOfRange(1000, 2000), rangeBody)

        // 3. Full 650 KB download via HTTP CONNECT DIRECT
        val connectRaw = sendHttpConnectDownload(httpProxyPort, "127.0.0.1", originPort, "/file.bin")
        val (connHdr, connBody) = splitHttpResponse(connectRaw)
        assertTrue("Expected 200 OK on CONNECT download, got: $connHdr", connHdr.contains("200 OK"))
        assertEquals(payload.size, connBody.size)
        assertArrayEquals(expectedSha, MessageDigest.getInstance("SHA-256").digest(connBody))

        // 4. Full 650 KB download via SOCKS5 DIRECT
        val socksRaw = sendSocks5Download(socksProxyPort, "127.0.0.1", originPort, "/file.bin")
        val (socksHdr, socksBody) = splitHttpResponse(socksRaw)
        assertTrue("Expected 200 OK on SOCKS5 download, got: $socksHdr", socksHdr.contains("200 OK"))
        assertEquals(payload.size, socksBody.size)
        assertArrayEquals(expectedSha, MessageDigest.getInstance("SHA-256").digest(socksBody))

        // 5. Unreachable DIRECT target returns explicit HTTP 502 rather than silent blank close
        val unreachablePort = reservePort()
        val failRaw = sendRawHttpViaProxy(httpProxyPort, "GET http://127.0.0.1:$unreachablePort/missing HTTP/1.1\r\nHost: 127.0.0.1:$unreachablePort\r\nConnection: close\r\n\r\n")
        assertTrue("Expected explicit 502 Bad Gateway, got: ${String(failRaw)}", String(failRaw).contains("502 Bad Gateway"))
    }

    @Test
    fun `tun helper split tunneling generates valid PowerShell for BOTH all-apps and only-selected-apps modes`() {
        val fakeExeA = File(tempDir, "firefox.exe").apply { writeText("stub") }.absolutePath
        val fakeExeB = File(tempDir, "chrome.exe").apply { writeText("stub") }.absolutePath
        val fakeHev = DesktopBinaryManager().prepareBinary("hev-socks5-tunnel")

        TunHelper.writeParams(
            socksTargetPort = 2020,
            dataDir = tempDir,
            mtu = 1280,
            bypassExes = setOf(fakeExeB),
            blockedExes = setOf(fakeExeB),
            tunnelAllApps = false,
            directIps = emptyList(),
            hevExePath = fakeHev,
            coreExes = setOf(fakeHev),
            tunneledExes = setOf(fakeExeA)
        )
        TunHelper.writeHelperScript(tempDir)
        TunHelper.writeCleanupScript(tempDir)

        val paramsText = File(tempDir, "tun-params.json").readText()
        assertTrue("tun-params.json missing tunneledExes", paramsText.contains("\"tunneledExes\":[") && paramsText.contains("firefox.exe"))
        assertTrue("tun-params.json missing tunnelAllApps:false", paramsText.contains("\"tunnelAllApps\":false"))

        val helperText = File(tempDir, "tun-helper.ps1").readText()
        assertTrue("ONLY_SELECTED split tunneling branch missing", helperText.contains("ONLY_SELECTED") && helperText.contains("keepTun"))

        val parseCheck = ProcessBuilder(
            "powershell", "-NoProfile", "-Command",
            "\$errs = \$null; \$errs2 = \$null; " +
                "[System.Management.Automation.Language.Parser]::ParseFile('${File(tempDir, "tun-helper.ps1").absolutePath.replace("'", "''")}', [ref]\$null, [ref]\$errs) | Out-Null; " +
                "[System.Management.Automation.Language.Parser]::ParseFile('${File(tempDir, "tun-cleanup.ps1").absolutePath.replace("'", "''")}', [ref]\$null, [ref]\$errs2) | Out-Null; " +
                "if (\$errs.Count -gt 0 -or \$errs2.Count -gt 0) { Write-Error (\$errs + \$errs2 | Out-String); exit 1 }"
        ).redirectErrorStream(true).start()
        assertTrue(parseCheck.waitFor(8, TimeUnit.SECONDS))
        val out = parseCheck.inputStream.bufferedReader().readText()
        assertEquals("PowerShell syntax errors in generated split-tunneling script:\n$out", 0, parseCheck.exitValue())
    }

    @Test
    fun `upgraded offline iran-direct-custom srs validates cleanly with sing-box and ipv4 strategy`() {
        val singBox = DesktopBinaryManager().prepareBinary("sing-box")
        val bundle = DesktopRoutingManager.resolveSrsBundle(tempDir)
        assertTrue(
            "Upgraded iran-direct-custom.srs should be >= 100 KB (got ${bundle.iranCustom.length()})",
            bundle.iranCustom.length() >= 100_000L
        )

        val cfg = DesktopRoutingManager.buildRouterConfig(
            routerSocksPort = reservePort(),
            routerHttpPort = reservePort(),
            upstreamSocksPort = reservePort(),
            srsBundle = bundle,
            bypassIran = true,
            userRules = emptyList(),
            bindInterface = null,
            logLevel = "warn",
            preferIpv4OnlyDirect = true
        )
        assertTrue("Expected direct-wan domain_resolver ipv4_only strategy", cfg.contains("ipv4_only"))
        val cfgFile = File(tempDir, "router-ipv4-check.json").apply { writeText(cfg, Charsets.UTF_8) }
        val err = DesktopRoutingManager.runSingBoxCheck(singBox, cfgFile, tempDir)
        assertEquals("sing-box check failed: $err", null, err)
    }

    private fun readHttpHeader(ins: InputStream): String {
        val baos = ByteArrayOutputStream()
        val tail = IntArray(4)
        var n = 0
        while (n < 16384) {
            val b = ins.read()
            if (b < 0) break
            baos.write(b)
            n++
            tail[0] = tail[1]; tail[1] = tail[2]; tail[2] = tail[3]; tail[3] = b
            if (tail[0] == 13 && tail[1] == 10 && tail[2] == 13 && tail[3] == 10) break
        }
        return String(baos.toByteArray(), Charsets.ISO_8859_1)
    }

    private fun sendRawHttpViaProxy(proxyPort: Int, rawRequest: String): ByteArray {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", proxyPort), 3000)
            s.soTimeout = 5000
            s.getOutputStream().write(rawRequest.toByteArray(Charsets.US_ASCII))
            s.getOutputStream().flush()
            return s.getInputStream().readBytes()
        }
    }

    private fun sendHttpConnectDownload(proxyPort: Int, targetHost: String, targetPort: Int, path: String): ByteArray {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", proxyPort), 3000)
            s.soTimeout = 8000
            val out = s.getOutputStream()
            val ins = s.getInputStream()
            out.write("CONNECT $targetHost:$targetPort HTTP/1.1\r\nHost: $targetHost:$targetPort\r\n\r\n".toByteArray())
            out.flush()
            val connectHdr = readHttpHeader(ins)
            assertTrue("CONNECT handshake failed: $connectHdr", connectHdr.contains("200"))
            out.write("GET $path HTTP/1.1\r\nHost: $targetHost:$targetPort\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            return ins.readBytes()
        }
    }

    private fun sendSocks5Download(proxyPort: Int, targetHost: String, targetPort: Int, path: String): ByteArray {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", proxyPort), 3000)
            s.soTimeout = 8000
            val out = s.getOutputStream()
            val ins = s.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = ByteArray(2)
            assertEquals(2, ins.readNBytes(greet, 0, 2))
            val hostBytes = targetHost.toByteArray(Charsets.UTF_8)
            val req = ByteArrayOutputStream()
            req.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()))
            req.write(hostBytes)
            req.write((targetPort ushr 8) and 0xFF)
            req.write(targetPort and 0xFF)
            out.write(req.toByteArray())
            out.flush()
            val rep = ByteArray(10)
            assertEquals(10, ins.readNBytes(rep, 0, 10))
            assertEquals(0x00.toByte(), rep[1])
            out.write("GET $path HTTP/1.1\r\nHost: $targetHost:$targetPort\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            return ins.readBytes()
        }
    }

    private fun splitHttpResponse(raw: ByteArray): Pair<String, ByteArray> {
        for (i in 0..raw.size - 4) {
            if (raw[i] == 13.toByte() && raw[i + 1] == 10.toByte() && raw[i + 2] == 13.toByte() && raw[i + 3] == 10.toByte()) {
                val hdr = String(raw, 0, i, Charsets.US_ASCII)
                val body = raw.copyOfRange(i + 4, raw.size)
                return hdr to body
            }
        }
        return String(raw, Charsets.US_ASCII) to ByteArray(0)
    }
}
