package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.AetherLogLevel
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel
import io.github.immaghzbad.aetherst.shared.net.edgeRaceSessionIsActive
import io.github.immaghzbad.aetherst.shared.net.isTransientProxyPassDiagnostic
import io.github.immaghzbad.aetherst.shared.net.firefoxHttp1ConnectAuthSchemes
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread

class FirefoxVpnTest {

    @Test
    fun selectedFastlyEdgeRemainsUsableAfterLoserConnectionsAreCancelled() {
        assertTrue(edgeRaceSessionIsActive(tunnelRunning = true, raceCancelled = true, isWinner = true, keepWinnerActive = true))
        assertFalse(edgeRaceSessionIsActive(tunnelRunning = true, raceCancelled = true, isWinner = false, keepWinnerActive = true))
        assertFalse(edgeRaceSessionIsActive(tunnelRunning = false, raceCancelled = true, isWinner = true, keepWinnerActive = true))
        assertFalse(edgeRaceSessionIsActive(tunnelRunning = true, raceCancelled = true, isWinner = true, keepWinnerActive = false))
    }

    @Test
    fun fastlyMasqueHttp1FallbackUsesBearerEvenWhenLegacyEdgePreferredProxyPass() {
        assertEquals(
            listOf("Bearer"),
            firefoxHttp1ConnectAuthSchemes("us.m1.fastly-masque.net", 2499, "ProxyPass")
        )
        assertEquals(
            listOf("Bearer"),
            firefoxHttp1ConnectAuthSchemes("edge.example", 2499, "ProxyPass")
        )
        assertEquals(
            listOf("ProxyPass", "Bearer"),
            firefoxHttp1ConnectAuthSchemes("legacy.example", 443, "ProxyPass")
        )
    }

    private lateinit var tempDir: File
    private lateinit var serverSslContext: SSLContext
    private lateinit var clientTrustManagers: Array<TrustManager>
    private val closables = mutableListOf<AutoCloseable>()

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("aetherst-firefox-test-").toFile()
        LogRepository.currentAppLogLevel = AetherLogLevel.INFO
        LogRepository.clear()

        val p12File = File(tempDir, "test-edge.p12")
        val password = "testpassword".toCharArray()
        val keytoolName = if (System.getProperty("os.name").lowercase().contains("win")) "keytool.exe" else "keytool"
        val keytoolPath = File(File(System.getProperty("java.home"), "bin"), keytoolName).absolutePath
        val proc = ProcessBuilder(
            keytoolPath,
            "-genkeypair",
            "-alias", "firefox-test",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "30",
            "-storetype", "PKCS12",
            "-keystore", p12File.absolutePath,
            "-storepass", String(password),
            "-keypass", String(password),
            "-dname", "CN=127.0.0.1, O=AetherST-Test",
            "-ext", "SAN=DNS:localhost,DNS:www.cloudflare.com,IP:127.0.0.1,IP:1.1.1.1"
        ).redirectErrorStream(true).start()
        val ok = proc.waitFor(20, TimeUnit.SECONDS)
        val out = proc.inputStream.bufferedReader().readText()
        assertTrue("keytool must generate test keystore: $out", ok && proc.exitValue() == 0 && p12File.exists())

        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(p12File).use { ks.load(it, password) }

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, password)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(ks)
        }
        serverSslContext = SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }
        clientTrustManagers = tmf.trustManagers
    }

    @After
    fun tearDown() {
        closables.forEach { runCatching { it.close() } }
        closables.clear()
        tempDir.deleteRecursively()
    }

    private fun startTlsServer(alpnProtocol: String = "h2"): SSLServerSocket {
        val ss = serverSslContext.serverSocketFactory.createServerSocket(
            0, 16, InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket
        ss.soTimeout = 10_000
        if (alpnProtocol.isNotEmpty()) {
            ss.sslParameters = ss.sslParameters.apply {
                applicationProtocols = arrayOf(alpnProtocol)
            }
        }
        closables.add(ss)
        return ss
    }

    private fun readH2Frame(inp: DataInputStream): Triple<Int, Int, Pair<Int, ByteArray>> {
        val hdr = ByteArray(9)
        inp.readFully(hdr)
        val len = ((hdr[0].toInt() and 0xFF) shl 16) or ((hdr[1].toInt() and 0xFF) shl 8) or (hdr[2].toInt() and 0xFF)
        val type = hdr[3].toInt() and 0xFF
        val flags = hdr[4].toInt() and 0xFF
        val sid = ((hdr[5].toInt() and 0x7F) shl 24) or ((hdr[6].toInt() and 0xFF) shl 16) or ((hdr[7].toInt() and 0xFF) shl 8) or (hdr[8].toInt() and 0xFF)
        val payload = ByteArray(len)
        if (len > 0) inp.readFully(payload)
        return Triple(type, flags, sid to payload)
    }

    private fun writeH2Frame(out: OutputStream, type: Int, flags: Int, streamId: Int, payload: ByteArray) {
        val len = payload.size
        val hdr = byteArrayOf(
            ((len ushr 16) and 0xFF).toByte(),
            ((len ushr 8) and 0xFF).toByte(),
            (len and 0xFF).toByte(),
            (type and 0xFF).toByte(),
            (flags and 0xFF).toByte(),
            ((streamId ushr 24) and 0x7F).toByte(),
            ((streamId ushr 16) and 0xFF).toByte(),
            ((streamId ushr 8) and 0xFF).toByte(),
            (streamId and 0xFF).toByte()
        )
        synchronized(out) {
            out.write(hdr)
            if (len > 0) out.write(payload)
            out.flush()
        }
    }

    private fun hpackLiteralIncremental(name: String, value: String): ByteArray {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val valBytes = value.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(0x40)
        out.write(nameBytes.size)
        out.write(nameBytes)
        out.write(valBytes.size)
        out.write(valBytes)
        return out.toByteArray()
    }

    private fun hpackLiteralNeverIndexed(name: String, value: String): ByteArray {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val valBytes = value.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(0x00)
        out.write(nameBytes.size)
        out.write(nameBytes)
        out.write(valBytes.size)
        out.write(valBytes)
        return out.toByteArray()
    }

    private fun startTraceHttpsTarget(traceBody: String): Int {
        val targetSs = startTlsServer(alpnProtocol = "")
        thread(start = true, isDaemon = true, name = "TestHttpsTarget") {
            while (!targetSs.isClosed) {
                try {
                    val s = targetSs.accept() as SSLSocket
                    s.soTimeout = 5_000
                    thread(start = true, isDaemon = true) {
                        s.use { sock ->
                            sock.startHandshake()
                            val reader = sock.inputStream.bufferedReader()
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                            }
                            val resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n$traceBody"
                            sock.outputStream.write(resp.toByteArray(Charsets.US_ASCII))
                            sock.outputStream.flush()
                        }
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }
        return targetSs.localPort
    }

    @Test
    fun h2ConnectWith407DynamicTableContinuationAndHttpsExitProbe() {
        val tracePort = startTraceHttpsTarget("fl=21f1\nh=1.1.1.1\nip=203.0.113.42\nloc=DE\n")
        val edgeSs = startTlsServer("h2")
        val sawBearerThenProxyPass = java.util.concurrent.atomic.AtomicBoolean(false)

        thread(start = true, isDaemon = true, name = "MockFirefoxEdgeH2") {
            try {
                (edgeSs.accept() as SSLSocket).use { sock ->
                    sock.soTimeout = 8_000
                    sock.startHandshake()
                    val inp = DataInputStream(sock.inputStream)
                    val out = sock.outputStream
                    val preface = ByteArray(24)
                    inp.readFully(preface)
                    assertEquals("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", String(preface, Charsets.US_ASCII))

                    // Server SETTINGS + wait client SETTINGS
                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))

                    var seenFirstHeaders = false
                    var activeStreamId = -1
                    var upstreamSock: Socket? = null

                    while (!sock.isClosed) {
                        val (type, flags, sidPayload) = readH2Frame(inp)
                        val (sid, payload) = sidPayload
                        when (type) {
                            0x04 -> if ((flags and 0x01) == 0) writeH2Frame(out, 0x04, 0x01, 0, ByteArray(0))
                            0x01 -> {
                                val decoded = String(payload, Charsets.ISO_8859_1)
                                if (!seenFirstHeaders) {
                                    seenFirstHeaders = true
                                    assertTrue("First attempt should send Bearer", decoded.contains("Bearer test-jwt"))
                                    // Send 407 split across HEADERS (dynamic insert) + CONTINUATION (END_HEADERS)
                                    val part1 = ByteArrayOutputStream().apply {
                                        write(hpackLiteralIncremental(":status", "407"))
                                    }.toByteArray()
                                    val part2 = ByteArrayOutputStream().apply {
                                        write(hpackLiteralIncremental("proxy-authenticate", "ProxyPass realm=\"mozilla\""))
                                    }.toByteArray()
                                    writeH2Frame(out, 0x01, 0x00, sid, part1)
                                    writeH2Frame(out, 0x09, 0x04, sid, part2)
                                } else {
                                    assertTrue("Retry attempt should send ProxyPass", decoded.contains("ProxyPass test-jwt"))
                                    sawBearerThenProxyPass.set(true)
                                    activeStreamId = sid
                                    // Static index 8 = :status 200 (0x88) + dynamic index 62 ("proxy-authenticate")
                                    val h200 = byteArrayOf(0x88.toByte(), (0x80 or 62).toByte())
                                    writeH2Frame(out, 0x01, 0x04, sid, h200)

                                    val target = Socket("127.0.0.1", tracePort)
                                    upstreamSock = target
                                    closables.add(target)
                                    thread(start = true, isDaemon = true, name = "RelayDown") {
                                        val buf = ByteArray(4096)
                                        try {
                                            val tIn: InputStream = target.inputStream
                                            while (true) {
                                                val n = tIn.read(buf)
                                                if (n < 0) break
                                                writeH2Frame(out, 0x00, 0x00, sid, buf.copyOfRange(0, n))
                                            }
                                        } catch (_: Exception) {
                                        } finally {
                                            runCatching { writeH2Frame(out, 0x00, 0x01, sid, ByteArray(0)) }
                                        }
                                    }
                                }
                            }
                            0x00 -> {
                                if (sid == activeStreamId && payload.isNotEmpty()) {
                                    upstreamSock?.outputStream?.apply {
                                        write(payload)
                                        flush()
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }

        val tunnel = FirefoxVpnExitTunnel(token = "test-jwt", country = "DE", binaryPath = null, workingDir = tempDir.absolutePath)
        tunnel.setRunningForTest(true)
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "test-jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })

        assertTrue("Edge TLS + ALPN h2 connect must succeed: ${session.lastFailureSummary()}", session.connect())
        val outcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))

        assertTrue("Must have retried Bearer -> ProxyPass", sawBearerThenProxyPass.get())
        assertEquals("ProxyPass", session.preferredAuthScheme)
        assertNull("Probe failure must be null, got: ${outcome.failureReason}", outcome.failureReason)
        assertEquals("203.0.113.42", outcome.exitIp)
    }

    @Test
    fun h2Connect400WithErrorBodyCapturedInFailureSummary() {
        val edgeSs = startTlsServer("h2")
        thread(start = true, isDaemon = true, name = "MockFirefoxEdge400") {
            while (!edgeSs.isClosed) {
                try {
                    val sock = edgeSs.accept() as SSLSocket
                    sock.soTimeout = 5_000
                    thread(start = true, isDaemon = true) {
                        runCatching {
                            sock.use { s ->
                                s.startHandshake()
                                if (s.applicationProtocol == "h2") {
                                    val inp = DataInputStream(s.inputStream)
                                    val out = s.outputStream
                                    inp.readFully(ByteArray(24))
                                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))
                                    while (!s.isClosed) {
                                        val (type, flags, sidPayload) = readH2Frame(inp)
                                        val (sid, _) = sidPayload
                                        when (type) {
                                            0x04 -> if ((flags and 0x01) == 0) writeH2Frame(out, 0x04, 0x01, 0, ByteArray(0))
                                            0x01 -> {
                                                val h400 = ByteArrayOutputStream().apply {
                                                    write(hpackLiteralNeverIndexed(":status", "400"))
                                                    write(hpackLiteralNeverIndexed("content-type", "text/plain"))
                                                }.toByteArray()
                                                writeH2Frame(out, 0x01, 0x04, sid, h400)
                                                writeH2Frame(out, 0x00, 0x01, sid, "parsing JWT failed".toByteArray(Charsets.UTF_8))
                                            }
                                        }
                                    }
                                } else {
                                    s.outputStream.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                                    s.outputStream.flush()
                                }
                            }
                        }
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }

        val tunnel = FirefoxVpnExitTunnel(token = "bad-jwt", country = "US", binaryPath = null, workingDir = tempDir.absolutePath)
        tunnel.setRunningForTest(true)
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "bad-jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })

        assertTrue(session.connect())
        val outcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))

        assertNull(outcome.exitIp)
        val failure = outcome.failureReason.orEmpty()
        assertTrue("Failure must contain HTTP 400: $failure", failure.contains("400"))
        assertTrue("Failure must preserve error DATA body: $failure", failure.contains("parsing JWT failed"))
        assertTrue(session.lastFailureSummary().orEmpty().contains("parsing JWT failed"))
    }

    @Test
    fun h2GoAwayDecodedAndReportedCleanly() {
        val edgeSs = startTlsServer("h2")
        val sentGoAway = CountDownLatch(1)
        thread(start = true, isDaemon = true, name = "MockFirefoxEdgeGoAway") {
            try {
                (edgeSs.accept() as SSLSocket).use { sock ->
                    sock.soTimeout = 5_000
                    sock.startHandshake()
                    val inp = DataInputStream(sock.inputStream)
                    val out = sock.outputStream
                    inp.readFully(ByteArray(24))
                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))
                    val debug = "rate-limit-edge".toByteArray(Charsets.UTF_8)
                    val goAwayPayload = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 2) + debug
                    writeH2Frame(out, 0x07, 0x00, 0, goAwayPayload)
                    sentGoAway.countDown()
                    Thread.sleep(250)
                }
            } catch (_: Exception) {
            }
        }

        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })

        assertTrue(session.connect())
        assertTrue(sentGoAway.await(5, TimeUnit.SECONDS))
        Thread.sleep(150)
        assertNull(session.openConnectStream("1.1.1.1", 443, timeoutMs = 1_000L))
        val summary = session.lastFailureSummary().orEmpty()
        assertTrue("Expected GOAWAY in summary: $summary", summary.contains("GOAWAY"))
        assertTrue("Expected err=2 in summary: $summary", summary.contains("err=2"))
        assertTrue("Expected debug text in summary: $summary", summary.contains("rate-limit-edge"))
    }

    @Test
    fun decodeH2HeadersStatefulTracksDynamicTableAcrossFrames() {
        val dynamicTable = mutableListOf<Pair<String, String>>()
        val frame1 = ByteArrayOutputStream().apply {
            write(hpackLiteralIncremental("proxy-authenticate", "ProxyPass realm=\"moz\""))
            write(hpackLiteralNeverIndexed(":status", "407"))
        }.toByteArray()
        val decoded1 = FirefoxVpnExitTunnel.decodeH2HeadersStateful(frame1, 0, frame1.size, dynamicTable)
        assertEquals(407, decoded1.status)
        assertEquals("ProxyPass realm=\"moz\"", decoded1.headers["proxy-authenticate"])

        // Frame 2 uses static index 8 (:status 200) and dynamic table index 62
        val frame2 = byteArrayOf(0x88.toByte(), (0x80 or 62).toByte())
        val decoded2 = FirefoxVpnExitTunnel.decodeH2HeadersStateful(frame2, 0, frame2.size, dynamicTable)
        assertEquals(200, decoded2.status)
        assertEquals("ProxyPass realm=\"moz\"", decoded2.headers["proxy-authenticate"])
    }

    @Test
    fun exitProbeRejectsIranLocAndPlaintextHttpWithoutIp() {
        val irTracePort = startTraceHttpsTarget("ip=5.160.10.20\nloc=IR\n")
        val plainServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        closables.add(plainServer)
        thread(start = true, isDaemon = true, name = "Plaintext301Server") {
            while (!plainServer.isClosed) {
                try {
                    plainServer.accept().use { s ->
                        s.outputStream.write("HTTP/1.1 301 Moved Permanently\r\nLocation: https://cloudflare.com/\r\nConnection: close\r\n\r\n".toByteArray())
                        s.outputStream.flush()
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }

        val edgeSs = startTlsServer("h2")
        thread(start = true, isDaemon = true, name = "MockFirefoxEdgeProbeRouter") {
            try {
                (edgeSs.accept() as SSLSocket).use { sock ->
                    sock.startHandshake()
                    val inp = DataInputStream(sock.inputStream)
                    val out = sock.outputStream
                    inp.readFully(ByteArray(24))
                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))
                    var streamCount = 0
                    val streamSocks = java.util.concurrent.ConcurrentHashMap<Int, Socket>()
                    while (!sock.isClosed) {
                        val (type, flags, sidPayload) = readH2Frame(inp)
                        val (sid, payload) = sidPayload
                        when (type) {
                            0x04 -> if ((flags and 0x01) == 0) writeH2Frame(out, 0x04, 0x01, 0, ByteArray(0))
                            0x01 -> {
                                streamCount++
                                writeH2Frame(out, 0x01, 0x04, sid, byteArrayOf(0x88.toByte()))
                                val destPort = if (streamCount == 1) irTracePort else plainServer.localPort
                                val target = Socket("127.0.0.1", destPort)
                                streamSocks[sid] = target
                                closables.add(target)
                                thread(start = true, isDaemon = true) {
                                    val buf = ByteArray(4096)
                                    try {
                                        while (true) {
                                            val n = target.inputStream.read(buf)
                                            if (n < 0) break
                                            writeH2Frame(out, 0x00, 0x00, sid, buf.copyOfRange(0, n))
                                        }
                                    } catch (_: Exception) {
                                    } finally {
                                        runCatching { writeH2Frame(out, 0x00, 0x01, sid, ByteArray(0)) }
                                    }
                                }
                            }
                            0x00 -> {
                                if (payload.isNotEmpty()) {
                                    streamSocks[sid]?.outputStream?.apply { write(payload); flush() }
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }

        val tunnel = FirefoxVpnExitTunnel(token = "jwt", country = "DE", binaryPath = null, workingDir = tempDir.absolutePath)
        tunnel.setRunningForTest(true)
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })
        assertTrue(session.connect())

        val irOutcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))
        assertNull(irOutcome.exitIp)
        assertTrue("IR exit must be rejected: ${irOutcome.failureReason}", irOutcome.failureReason.orEmpty().contains("IR"))

        val plainOutcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))
        assertNull(plainOutcome.exitIp)
        assertNotNull(plainOutcome.failureReason)
    }

    @Test
    fun parseRemoteSettingsServerListParsesMozillaSchemaAndSkipsQuarantined() {
        val sampleJson = """
            {
              "data": [
                {
                  "code": "de",
                  "name": "Germany",
                  "cities": [
                    {
                      "name": "Frankfurt",
                      "servers": [
                        {
                          "hostname": "de-fra-bad.example.net",
                          "quarantined": true,
                          "protocols": [{"name": "connect", "host": "de-fra-bad.example.net", "port": 2499}]
                        },
                        {
                          "hostname": "lime121.m1.fastly-masque.net",
                          "quarantined": false,
                          "protocols": [
                            {"name": "wireguard", "host": "198.51.100.1", "port": 51820},
                            {"name": "connect", "host": "lime121.m1.fastly-masque.net", "port": 2499}
                          ]
                        }
                      ]
                    }
                  ]
                },
                {
                  "country": "us",
                  "name": "United States",
                  "cities": [
                    {
                      "code": "nyc",
                      "servers": [
                        {"hostname": "us-nyc-fallback.example.net"}
                      ]
                    }
                  ]
                }
              ]
            }
        """.trimIndent()

        val servers = FirefoxVpnExitTunnel.parseRemoteSettingsServerList(sampleJson)
        assertEquals(2, servers.size)
        assertFalse(servers.any { it.host.contains("bad") })
        assertEquals("DE", servers[0].countryCode)
        assertEquals("lime121.m1.fastly-masque.net", servers[0].host)
        assertEquals(2499, servers[0].port)
        assertEquals("US", servers[1].countryCode)
        assertEquals(2499, servers[1].port)
    }

    @Test
    fun logRepositoryRedactsJwtAndProxyPassSecrets() {
        val sampleJwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OHNlY3JldCJ9.c2lnbmF0dXJlX3ZhbHVl"
        LogRepository.i("proxy-authorization: Bearer $sampleJwt", "FirefoxVpnTest")
        LogRepository.i("ProxyPass $sampleJwt raw=$sampleJwt", "FirefoxVpnTest")

        val messages = LogRepository.logs.value.map { it.message }
        assertEquals(2, messages.size)
        messages.forEach { msg ->
            assertFalse("JWT leaked in log message: $msg", msg.contains("eyJ"))
            assertFalse("Payload leaked in log message: $msg", msg.contains("c2lnbmF0dXJl"))
            assertTrue("Expected redaction placeholder in: $msg", msg.contains("[REDACTED"))
        }
    }

    @Test
    fun userCancellationDoesNotLogFailure() {
        val edgeSs = startTlsServer("h2")
        val tunnel = FirefoxVpnExitTunnel(token = "jwt", country = "DE", binaryPath = null, workingDir = tempDir.absolutePath)
        tunnel.setRunningForTest(false)

        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            runningCheck = { false },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })

        assertFalse(session.connect())
        assertEquals("Cancelled by user", session.lastFailureSummary())
        assertTrue(
            "Expected no FirefoxVpn error/warn logs on cancellation",
            LogRepository.logs.value.none { it.tag == "FirefoxVpn" }
        )
    }

    @Test
    fun edgeRaceWinnerWhoseRunningGateClosesIsNotUsable() {
        val edgeSs = startTlsServer("h2")
        thread(start = true, isDaemon = true) {
            runCatching {
                val sock = edgeSs.accept()
                closables.add(AutoCloseable { sock.close() })
                val buf = ByteArray(8192)
                val ins = sock.getInputStream()
                while (ins.read(buf) >= 0) { /* drain handshake + H2 preface */ }
            }
        }
        val gateOpen = AtomicBoolean(true)
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            runningCheck = { gateOpen.get() },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })

        val connected = session.connect()
        assertTrue("Connect failed: ${session.lastFailureSummary()}", connected)
        assertTrue("Open gate + live transport must be usable", session.canServe())

        // Regression: the edge race ends and closes the winner's running gate while the
        // TLS socket is still open. This is what stranded Android with SOCKS REP=5 for
        // every flow because isAlive() alone reported the session as healthy.
        gateOpen.set(false)
        assertTrue("Transport must still look alive", session.isAlive())
        assertFalse("Closed running gate must make the session unusable", session.canServe())
        assertNull(session.openConnectStream("example.com", 443))
        assertEquals("Cancelled by user", session.lastFailureSummary())
    }

    @Test
    fun http1ConnectWithWarmPoolAndFastlyAuthFailedImmediateRotation() {
        val tracePort = startTraceHttpsTarget("ip=198.51.100.88\nloc=NL\n")
        val edgeSs = startTlsServer("http/1.1")
        val refreshedJwt = java.util.concurrent.atomic.AtomicInteger(0)

        thread(start = true, isDaemon = true, name = "MockFirefoxEdgeHttp1AuthFail") {
            while (!edgeSs.isClosed) {
                try {
                    val sock = edgeSs.accept() as SSLSocket
                    sock.soTimeout = 6_000
                    thread(start = true, isDaemon = true) {
                        runCatching {
                            sock.startHandshake()
                            val ins = sock.inputStream
                            val out = sock.outputStream
                            val hdrBuf = ByteArrayOutputStream()
                            val one = ByteArray(1)
                            var tail = 0
                            while (ins.read(one) == 1) {
                                hdrBuf.write(one[0].toInt())
                                tail = ((tail shl 8) or (one[0].toInt() and 0xFF)) and -1
                                val cur = hdrBuf.toString(Charsets.ISO_8859_1.name())
                                if (cur.endsWith("\r\n\r\n")) break
                            }
                            val reqText = hdrBuf.toString(Charsets.ISO_8859_1.name())
                            if (reqText.contains("Bearer stale-jwt") || reqText.contains("ProxyPass stale-jwt")) {
                                out.write(
                                    ("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                                        "x-fastly-proxy-auth-failed: 1\r\n" +
                                        "Content-Length: 0\r\n\r\n").toByteArray(Charsets.US_ASCII)
                                )
                                out.flush()
                                sock.close()
                                return@runCatching
                            }
                            assertTrue("Expected rotated fresh-jwt in CONNECT header: $reqText", reqText.contains("Bearer fresh-jwt"))
                            out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                            out.flush()

                            val upstream = Socket("127.0.0.1", tracePort)
                            val tDown = thread(start = true, isDaemon = true) {
                                runCatching {
                                    upstream.inputStream.copyTo(out)
                                    out.flush()
                                }
                                runCatching { sock.close() }
                            }
                            runCatching {
                                ins.copyTo(upstream.outputStream)
                                upstream.outputStream.flush()
                            }
                            tDown.join(3_000)
                            runCatching { upstream.close() }
                        }
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }

        var currentToken = "stale-jwt"
        val refresher = io.github.immaghzbad.aetherst.shared.net.SingleFlightProxyPassRefresher()
        val warmPool = io.github.immaghzbad.aetherst.shared.net.WarmHttp1TlsPool()
        val tunnel = FirefoxVpnExitTunnel(token = currentToken, country = "NL", binaryPath = null, workingDir = tempDir.absolutePath)
        tunnel.setRunningForTest(true)

        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { currentToken },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers,
            warmHttp1Pool = warmPool,
            onPassRefused = { rejected ->
                refresher.onPassRefused(rejected, currentToken) {
                    refreshedJwt.incrementAndGet()
                    currentToken = "fresh-jwt"
                    "fresh-jwt"
                }
            }
        )
        closables.add(AutoCloseable { session.close(); warmPool.closeAll() })

        assertTrue(session.connect())
        assertEquals("http/1.1", session.negotiatedProtocol)
        val outcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))
        assertNull("Expected successful HTTP/1.1 CONNECT exit trace after immediate refresh: ${outcome.failureReason}", outcome.failureReason)
        assertEquals("198.51.100.88", outcome.exitIp)
        assertEquals("Pass should refresh cleanly once on x-fastly-proxy-auth-failed", 1, refreshedJwt.get())
    }

    @Test
    fun jwtClockSkewAndNbfExpEnforcedWithHttpDateCalibration() {
        val nowMs = java.util.concurrent.atomic.AtomicLong(1_000_000_000L * 1000L) // year 2001 local clock!
        val policy = io.github.immaghzbad.aetherst.shared.net.FirefoxJwtClockPolicy(localNowMs = { nowMs.get() })

        // Calibrate via HTTP Date header pointing to 2026-11-26 (epoch ~1_795_651_200)
        val delta = policy.calibrateFromHttpDate("Thu, 26 Nov 2026 00:00:00 GMT")
        assertNotNull(delta)
        val adjNow = policy.adjustedNowSeconds()

        fun makeJwt(nbf: Long, exp: Long): String {
            val hdr = io.github.immaghzbad.aetherst.shared.net.FirefoxBase64.encodeUrlNoPadding("""{"alg":"ES256"}""".toByteArray())
            val body = io.github.immaghzbad.aetherst.shared.net.FirefoxBase64.encodeUrlNoPadding("""{"nbf":$nbf,"iat":$nbf,"exp":$exp}""".toByteArray())
            return "$hdr.$body.c2ln"
        }

        val validJwt = makeJwt(adjNow - 10, adjNow + 600)
        val futureNbfJwt = makeJwt(adjNow + 120, adjNow + 720)
        val expiredJwt = makeJwt(adjNow - 700, adjNow - 10)

        assertTrue("Valid skewed JWT should be accepted after Date calibration", policy.isFresh(validJwt, 30))
        assertFalse("JWT before nbf must be rejected", policy.isFresh(futureNbfJwt, 30))
        assertFalse("Expired JWT must be rejected", policy.isFresh(expiredJwt, 30))
    }

    @Test
    fun httpCapsuleCodecAndPort443FallbackWorkCleanly() {
        val payload = "hello-stun".toByteArray(Charsets.UTF_8)
        val wire = io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.encodeDatagramCapsule(payload)
        val (decoded, consumed) = io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.decodeNextDatagram(wire, wire.size)
        assertNotNull(decoded)
        assertEquals(wire.size, consumed)
        assertEquals("hello-stun", String(decoded!!, Charsets.UTF_8))

        assertTrue(io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.isQuicOrProhibitedUdpPort(443, emptyMap(), 1000L))
        assertTrue(io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.isQuicOrProhibitedUdpPort(80, emptyMap(), 1000L))
        assertFalse(io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.isQuicOrProhibitedUdpPort(3478, emptyMap(), 1000L))
        assertTrue(io.github.immaghzbad.aetherst.shared.net.HttpCapsuleCodec.isQuicOrProhibitedUdpPort(3478, mapOf(3478 to 5000L), 1000L))

        assertEquals(2499, io.github.immaghzbad.aetherst.shared.net.resolveFirefoxEdgePort("us.m1.fastly-masque.net", null))
        assertEquals(443, io.github.immaghzbad.aetherst.shared.net.resolveFirefoxEdgePort("edge-connect.mozilla.net", null))
        assertEquals(2499, io.github.immaghzbad.aetherst.shared.net.resolveFirefoxEdgePort("edge-connect.mozilla.net", 2499))
    }

    @Test
    fun parallelDialRacesFastestRouteAndSingleFlightCoalescesRefreshes() {
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        closables.add(ss)
        val accepted = java.util.concurrent.atomic.AtomicInteger(0)
        thread(start = true, isDaemon = true) {
            while (!ss.isClosed) {
                runCatching {
                    val s = ss.accept()
                    accepted.incrementAndGet()
                    closables.add(s)
                }
            }
        }
        val winning = io.github.immaghzbad.aetherst.shared.net.raceParallelDials(4) {
            Socket().apply { connect(java.net.InetSocketAddress("127.0.0.1", ss.localPort), 2_000) }
        }
        assertNotNull(winning)
        closables.add(winning!!)

        // 16 concurrent x-fastly-proxy-auth-failed triggers collapse into 1 refresh call
        val refresher = io.github.immaghzbad.aetherst.shared.net.SingleFlightProxyPassRefresher()
        val fetchCount = java.util.concurrent.atomic.AtomicInteger(0)
        val latch = CountDownLatch(16)
        val outputs = java.util.Collections.synchronizedList(mutableListOf<String?>())
        val current = java.util.concurrent.atomic.AtomicReference("stale")
        val pool = java.util.concurrent.Executors.newFixedThreadPool(16)
        repeat(16) {
            pool.submit {
                val res = refresher.onPassRefused("stale", current.get()) {
                    fetchCount.incrementAndGet()
                    Thread.sleep(40)
                    current.set("fresh-rotated")
                    "fresh-rotated"
                }
                outputs.add(res)
                latch.countDown()
            }
        }
        assertTrue(latch.await(5, TimeUnit.SECONDS))
        pool.shutdown()
        assertEquals(1, fetchCount.get())
        assertTrue(outputs.all { it == "fresh-rotated" })
    }

    @Test
    fun concurrentH2ConnectStreamsMaintainStrictMonotonicStreamIdsUnderLoad() {
        val edgeSs = startTlsServer("h2")
        val receivedStreamIds = java.util.Collections.synchronizedList(mutableListOf<Int>())
        val outOfOrderError = java.util.concurrent.atomic.AtomicReference<String?>(null)

        thread(start = true, isDaemon = true, name = "MockFastlyStrictStreamIdServer") {
            try {
                (edgeSs.accept() as SSLSocket).use { sock ->
                    sock.soTimeout = 10_000
                    sock.startHandshake()
                    val inp = DataInputStream(sock.inputStream)
                    val out = sock.outputStream
                    inp.readFully(ByteArray(24))
                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))
                    var maxSeenStreamId = 0
                    while (!sock.isClosed) {
                        val (type, flags, sidPayload) = readH2Frame(inp)
                        val (sid, _) = sidPayload
                        when (type) {
                            0x04 -> if ((flags and 0x01) == 0) writeH2Frame(out, 0x04, 0x01, 0, ByteArray(0))
                            0x01 -> {
                                if (sid <= maxSeenStreamId) {
                                    outOfOrderError.compareAndSet(null, "Received out-of-order HEADERS streamId=$sid after maxSeen=$maxSeenStreamId")
                                    val debug = "closed stream id in HEADERS frame".toByteArray(Charsets.UTF_8)
                                    val goAwayPayload = byteArrayOf(
                                        ((maxSeenStreamId ushr 24) and 0x7F).toByte(),
                                        ((maxSeenStreamId ushr 16) and 0xFF).toByte(),
                                        ((maxSeenStreamId ushr 8) and 0xFF).toByte(),
                                        (maxSeenStreamId and 0xFF).toByte(),
                                        0, 0, 0, 5
                                    ) + debug
                                    writeH2Frame(out, 0x07, 0x00, 0, goAwayPayload)
                                    break
                                }
                                maxSeenStreamId = sid
                                receivedStreamIds.add(sid)
                                writeH2Frame(out, 0x01, 0x04, sid, byteArrayOf(0x88.toByte()))
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }

        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "valid-jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })
        assertTrue(session.connect())

        val workers = 24
        val startGate = CountDownLatch(1)
        val doneGate = CountDownLatch(workers)
        val openedCount = java.util.concurrent.atomic.AtomicInteger(0)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(workers)
        repeat(workers) {
            pool.submit {
                try {
                    startGate.await(5, TimeUnit.SECONDS)
                    val stream = session.openConnectStream("1.1.1.1", 443, timeoutMs = 4_000L)
                    if (stream != null) {
                        openedCount.incrementAndGet()
                        stream.close()
                    }
                } finally {
                    doneGate.countDown()
                }
            }
        }
        startGate.countDown()
        assertTrue(doneGate.await(10, TimeUnit.SECONDS))
        pool.shutdown()

        assertNull("Server must never observe out-of-order stream IDs: ${outOfOrderError.get()}", outOfOrderError.get())
        assertEquals("All 24 concurrent H2 streams must open without GOAWAY", workers, openedCount.get())
        assertEquals(workers, receivedStreamIds.size)
        assertEquals("Stream IDs on wire must be strictly sorted", receivedStreamIds.sorted(), receivedStreamIds.toList())
    }

    @Test
    fun iranianCensorshipSinkholeIpsAreBlockedNeverRoutedDirect() {
        val engine = io.github.immaghzbad.aetherst.shared.net.SharedRoutingEngine(
            rules = emptyList(),
            bypassIran = true
        )
        val v4Sinkhole = engine.resolve("10.10.34.35", 443, null, null, null)
        val v6Sinkhole = engine.resolve("2001:4188:2:600:10:10:34:35", 443, null, null, null)
        assertEquals(io.github.immaghzbad.aetherst.shared.model.RoutingMode.BLOCK, v4Sinkhole.mode)
        assertEquals(io.github.immaghzbad.aetherst.shared.model.RoutingMode.BLOCK, v6Sinkhole.mode)
    }

    @Test
    fun resolveCountryExitCandidatesUsesDiskCacheAndFastEdgeCacheWithoutNetwork() {
        FirefoxVpnExitTunnel.clearCachesForTest()
        val tempDir = Files.createTempDirectory("aether-ff-rs-cache").toFile()
        val closedSocks = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val deadSocksPort = closedSocks.localPort
        closedSocks.close()
        try {
            File(tempDir, "firefox-remote-settings.json").writeText(
                """
                {
                  "data": [
                    {
                      "code": "de",
                      "name": "Germany",
                      "cities": [
                        {
                          "name": "Frankfurt",
                          "servers": [
                            {
                              "hostname": "de-fra-wg-999",
                              "protocols": [
                                { "name": "connect", "host": "fra999.m1.fastly-masque.net", "port": 2499 }
                              ]
                            }
                          ]
                        }
                      ]
                    }
                  ]
                }
                """.trimIndent()
            )
            val startedMs = System.currentTimeMillis()
            val candidates = FirefoxVpnExitTunnel.resolveCountryExitCandidates(
                countryCode = "DE",
                socksHost = "127.0.0.1",
                socksPort = deadSocksPort,
                workingDir = tempDir.absolutePath
            )
            val elapsedMs = System.currentTimeMillis() - startedMs
            assertTrue("Cached Remote Settings lookup should not hit network (elapsed=${elapsedMs}ms)", elapsedMs < 1_000L)
            assertTrue(
                "Cached DE server fra999.m1.fastly-masque.net:2499 should be present",
                candidates.any { it.host == "fra999.m1.fastly-masque.net" && it.port == 2499 }
            )
            assertFalse(
                "Fastly MASQUE edges must never add port 443",
                candidates.any { it.host.contains("fastly-masque", ignoreCase = true) && it.port == 443 }
            )

            // A stale cache entry and Remote Settings records from other regions must not
            // silently override an explicit desktop country selection.
            FirefoxVpnExitTunnel.rememberWorkingEdge(
                "US",
                FirefoxVpnExitTunnel.EdgeEndpoint("cached-gh.m1.fastly-masque.net", 2499, "GH")
            )
            val strictUsCandidates = FirefoxVpnExitTunnel.resolveCountryExitCandidates(
                countryCode = "US",
                socksHost = "127.0.0.1",
                socksPort = deadSocksPort,
                workingDir = tempDir.absolutePath
            )
            assertTrue(strictUsCandidates.isNotEmpty())
            assertTrue(strictUsCandidates.all { it.countryCode.equals("US", ignoreCase = true) })
            assertFalse(strictUsCandidates.any { it.host == "cached-gh.m1.fastly-masque.net" })
            val automaticCandidates = FirefoxVpnExitTunnel.resolveCountryExitCandidates(
                countryCode = "AUTO",
                socksHost = "127.0.0.1",
                socksPort = deadSocksPort,
                workingDir = tempDir.absolutePath
            )
            assertTrue("AUTO may use cross-country fallbacks", automaticCandidates.any { it.countryCode == "DE" })

            FirefoxVpnExitTunnel.rememberWorkingEdge(
                "DE",
                FirefoxVpnExitTunnel.EdgeEndpoint("fast-de.m1.fastly-masque.net", 2499, "DE")
            )
            val prioritized = FirefoxVpnExitTunnel.resolveCountryExitCandidates(
                countryCode = "DE",
                socksHost = "127.0.0.1",
                socksPort = deadSocksPort,
                workingDir = tempDir.absolutePath
            )
            assertEquals("fast-de.m1.fastly-masque.net", prioritized.first().host)
            assertEquals(2499, prioritized.first().port)
        } finally {
            FirefoxVpnExitTunnel.clearCachesForTest()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun resolveDnsOverInTunnelDoHReusesKeepAliveTlsConnection() {
        val tlsAccepted = AtomicInteger(0)
        val queriesServed = AtomicInteger(0)
        val dohServer = startTlsServer("http/1.1")
        val dohThread = thread(start = true, isDaemon = true) {
            while (!dohServer.isClosed) {
                val sock = runCatching { dohServer.accept() }.getOrNull() as? SSLSocket ?: break
                tlsAccepted.incrementAndGet()
                thread(start = true, isDaemon = true) {
                    sock.use { tls ->
                        runCatching {
                            val ins = tls.inputStream
                            val out = tls.outputStream
                            while (!tls.isClosed) {
                                val headerBuf = ByteArrayOutputStream()
                                var matchedEnd = false
                                var prev = 0
                                var state = 0
                                while (true) {
                                    val b = ins.read()
                                    if (b < 0) break
                                    headerBuf.write(b)
                                    state = when {
                                        (state == 0 || state == 2) && b == '\r'.code -> state + 1
                                        state == 1 && b == '\n'.code -> 2
                                        state == 3 && b == '\n'.code -> { matchedEnd = true; break }
                                        else -> 0
                                    }
                                    prev = b
                                }
                                if (!matchedEnd || prev < 0) break
                                val headerText = headerBuf.toString(Charsets.US_ASCII.name())
                                val contentLength = Regex("""(?im)^Content-Length:\s*(\d+)""")
                                    .find(headerText)?.groupValues?.get(1)?.toIntOrNull() ?: 0
                                val reqBody = ByteArray(contentLength)
                                DataInputStream(ins).readFully(reqBody)
                                queriesServed.incrementAndGet()

                                val dnsResp = ByteArray(28).apply {
                                    if (reqBody.size >= 2) {
                                        this[0] = reqBody[0]
                                        this[1] = reqBody[1]
                                    }
                                    this[2] = 0x81.toByte()
                                    this[3] = 0x80.toByte()
                                }
                                val httpRespHeaders = (
                                    "HTTP/1.1 200 OK\r\n" +
                                    "Content-Type: application/dns-message\r\n" +
                                    "Content-Length: ${dnsResp.size}\r\n" +
                                    "Connection: keep-alive\r\n\r\n"
                                ).toByteArray(Charsets.US_ASCII)
                                out.write(httpRespHeaders)
                                out.write(dnsResp)
                                out.flush()
                            }
                        }
                    }
                }
            }
        }

        val edgeServer = startTlsServer("h2")
        val h2ConnectStreamsOpened = AtomicInteger(0)
        val edgeThread = thread(start = true, isDaemon = true) {
            val edgeSock = runCatching { edgeServer.accept() as SSLSocket }.getOrNull() ?: return@thread
            edgeSock.use { client ->
                val inp = DataInputStream(client.inputStream)
                val out = client.outputStream
                val writeLock = Any()
                val preface = ByteArray(24)
                inp.readFully(preface)
                synchronized(writeLock) {
                    writeH2Frame(out, type = 0x04, flags = 0x00, streamId = 0, payload = byteArrayOf(
                        0x00, 0x04, 0x00, 0x10, 0x00, 0x00 // INITIAL_WINDOW_SIZE = 1 MiB
                    ))
                    out.flush()
                }
                val upstreamSockets = mutableMapOf<Int, Socket>()
                try {
                    while (!client.isClosed) {
                        val (type, flags, idPayload) = readH2Frame(inp)
                        val (streamId, payload) = idPayload
                        when (type) {
                            0x04 -> if ((flags and 0x01) == 0) {
                                synchronized(writeLock) {
                                    writeH2Frame(out, type = 0x04, flags = 0x01, streamId = 0, payload = ByteArray(0))
                                    out.flush()
                                }
                            }
                            0x01 -> {
                                h2ConnectStreamsOpened.incrementAndGet()
                                val upstream = Socket("127.0.0.1", dohServer.localPort)
                                upstreamSockets[streamId] = upstream
                                val hdrPayload = hpackLiteralIncremental(":status", "200")
                                synchronized(writeLock) {
                                    writeH2Frame(out, type = 0x01, flags = 0x04, streamId = streamId, payload = hdrPayload)
                                    out.flush()
                                }
                                thread(start = true, isDaemon = true) {
                                    val buf = ByteArray(4096)
                                    try {
                                        val uIn = upstream.getInputStream()
                                        while (!client.isClosed && !upstream.isClosed) {
                                            val n = uIn.read(buf)
                                            if (n <= 0) break
                                            synchronized(writeLock) {
                                                writeH2Frame(out, type = 0x00, flags = 0x00, streamId = streamId, payload = buf.copyOf(n))
                                                out.flush()
                                            }
                                        }
                                    } catch (_: Exception) {
                                    } finally {
                                        synchronized(writeLock) {
                                            runCatching {
                                                writeH2Frame(out, type = 0x00, flags = 0x01, streamId = streamId, payload = ByteArray(0))
                                                out.flush()
                                            }
                                        }
                                        runCatching { upstream.close() }
                                    }
                                }
                            }
                            0x00 -> {
                                val u = upstreamSockets[streamId]
                                if (u != null && payload.isNotEmpty()) {
                                    runCatching {
                                        u.getOutputStream().write(payload)
                                        u.getOutputStream().flush()
                                    }
                                }
                                if ((flags and 0x01) != 0) {
                                    runCatching { u?.close() }
                                }
                            }
                            0x03 -> {
                                runCatching { upstreamSockets.remove(streamId)?.close() }
                            }
                            0x06 -> if ((flags and 0x01) == 0 && payload.size == 8) {
                                synchronized(writeLock) {
                                    writeH2Frame(out, type = 0x06, flags = 0x01, streamId = 0, payload = payload)
                                    out.flush()
                                }
                            }
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    upstreamSockets.values.forEach { runCatching { it.close() } }
                }
            }
        }

        val tempDir = Files.createTempDirectory("aether-ff-doh-pool").toFile()
        val tunnel = FirefoxVpnExitTunnel(
            binaryPath = null,
            workingDir = tempDir.absolutePath,
            localListenPort = 0
        )
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeServer.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "test.jwt.token" },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers
        )
        try {
            assertTrue(session.connect())
            tunnel.setRunningForTest(true)
            tunnel.setActiveH2SessionForTest(session)

            fun buildDnsQuery(txIdHi: Int, txIdLo: Int, domain: String): ByteArray {
                val out = ByteArrayOutputStream()
                out.write(txIdHi); out.write(txIdLo)
                out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
                for (label in domain.split('.')) {
                    out.write(label.length)
                    out.write(label.toByteArray(Charsets.US_ASCII))
                }
                out.write(0)
                out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
                return out.toByteArray()
            }

            val q1 = buildDnsQuery(0x12, 0x34, "alpha-pool-test.example")
            val r1 = tunnel.resolveDnsOverInTunnelDoH(q1)
            assertNotNull("First in-tunnel DoH query should succeed", r1)
            assertEquals(0x12.toByte(), r1!![0])
            assertEquals(0x34.toByte(), r1[1])

            val q2 = buildDnsQuery(0x56, 0x78, "beta-pool-test.example")
            val r2 = tunnel.resolveDnsOverInTunnelDoH(q2)
            assertNotNull("Second in-tunnel DoH query should succeed", r2)
            assertEquals(0x56.toByte(), r2!![0])
            assertEquals(0x78.toByte(), r2[1])

            assertEquals("Both uncached DNS queries must hit server", 2, queriesServed.get())
            assertEquals("Keep-Alive DoH pool must reuse 1 TLS socket across both queries", 1, tlsAccepted.get())
            assertEquals("Only 1 H2 CONNECT stream should open for pooled DoH reuse", 1, h2ConnectStreamsOpened.get())
        } finally {
            tunnel.stop()
            session.close()
            runCatching { edgeServer.close() }
            runCatching { dohServer.close() }
            edgeThread.join(1000)
            dohThread.join(1000)
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun h2PingAckHandledCleanlyAndGoAwayTriggersSessionClose() {
        val edgeServer = startTlsServer("h2")
        val pingAckObserved = CountDownLatch(1)
        val serverThread = thread(start = true, isDaemon = true) {
            val client = runCatching { edgeServer.accept() as SSLSocket }.getOrNull() ?: return@thread
            client.use { s ->
                val inp = DataInputStream(s.inputStream)
                val out = s.outputStream
                inp.readFully(ByteArray(24))
                // Wait for client SETTINGS
                readH2Frame(inp)
                writeH2Frame(out, type = 0x04, flags = 0x01, streamId = 0, payload = ByteArray(0))
                val pingPayload = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
                writeH2Frame(out, type = 0x06, flags = 0x00, streamId = 0, payload = pingPayload)
                out.flush()

                val deadline = System.currentTimeMillis() + 3_000L
                while (System.currentTimeMillis() < deadline) {
                    val (type, flags, idPayload) = runCatching { readH2Frame(inp) }.getOrNull() ?: break
                    if (type == 0x06 && (flags and 0x01) != 0 && idPayload.second.contentEquals(pingPayload)) {
                        pingAckObserved.countDown()
                        writeH2Frame(
                            out,
                            type = 0x07,
                            flags = 0x00,
                            streamId = 0,
                            payload = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0) + "idle-retire".toByteArray()
                        )
                        out.flush()
                        break
                    }
                }
            }
        }

        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeServer.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers
        )
        try {
            assertTrue(session.connect())
            assertTrue("Client should ACK server PING cleanly", pingAckObserved.await(3, TimeUnit.SECONDS))
            val waitClose = System.currentTimeMillis() + 3_000L
            while (session.isAlive() && System.currentTimeMillis() < waitClose) {
                Thread.sleep(25)
            }
            assertFalse("Session must become non-alive after GOAWAY", session.isAlive())
            assertTrue(session.lastFailureSummary()?.contains("GOAWAY") == true)
        } finally {
            session.close()
            runCatching { edgeServer.close() }
            serverThread.join(1000)
        }
    }

    @Test
    fun extractCountryCodeAndStrictSelectionPreventAutoToAuAndCrossCountryDrift() {
        FirefoxVpnExitTunnel.clearCachesForTest()
        val tempRsDir = Files.createTempDirectory("aether-ff-strict-rs").toFile()
        val closed = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val deadPort = closed.localPort
        closed.close()
        try {
            assertEquals("AUTO", FirefoxVpnExitTunnel.extractCountryCode("AUTO"))
            assertEquals("AUTO", FirefoxVpnExitTunnel.extractCountryCode("auto"))
            assertEquals("REC", FirefoxVpnExitTunnel.extractCountryCode("rec"))
            assertEquals("GB", FirefoxVpnExitTunnel.extractCountryCode("uk"))
            assertEquals("DE", FirefoxVpnExitTunnel.extractCountryCode("de|muc139.m1.fastly-masque.net:2499"))

            File(tempRsDir, "firefox-remote-settings.json").writeText(
                """
                {
                  "data": [
                    {
                      "name": "Missing Code Entry",
                      "cities": [
                        { "name": "Accra", "servers": [{ "hostname": "acc-bad", "protocols": [{ "name": "connect", "host": "p.m1.fastly-masque.net", "port": 2499 }] }] }
                      ]
                    },
                    {
                      "code": "de",
                      "name": "Germany",
                      "cities": [
                        { "name": "Frankfurt", "servers": [{ "hostname": "fra001", "protocols": [{ "name": "connect", "host": "fra001.m1.fastly-masque.net", "port": 2499 }] }] }
                      ]
                    },
                    {
                      "code": "us",
                      "name": "United States",
                      "cities": [
                        { "name": "Ashburn", "servers": [{ "hostname": "iad123", "protocols": [{ "name": "connect", "host": "iad123.m1.fastly-masque.net", "port": 2499 }] }] },
                        { "name": "Anycast", "servers": [{ "hostname": "us-anycast", "protocols": [{ "name": "connect", "host": "us.m1.fastly-masque.net", "port": 2499 }] }] }
                      ]
                    }
                  ]
                }
                """.trimIndent()
            )

            // Default blank country in UI represents USA strictly on Desktop.
            val blankStrict = FirefoxVpnExitTunnel.resolveCountryExitCandidates(
                countryCode = "",
                socksHost = "127.0.0.1",
                socksPort = deadPort,
                workingDir = tempRsDir.absolutePath,
                strictCountrySelection = true
            )
            assertTrue(blankStrict.isNotEmpty())
            assertTrue("Strict blank selection must stay in US only", blankStrict.all { it.countryCode == "US" })
            assertFalse("Strict selection must never include p.m1 anycast fallback", blankStrict.any { it.host == "p.m1.fastly-masque.net" })
            assertEquals("City-pinned US server must rank ahead of us.m1 anycast alias", "iad123.m1.fastly-masque.net", blankStrict.first().host)
        } finally {
            FirefoxVpnExitTunnel.clearCachesForTest()
            tempRsDir.deleteRecursively()
        }
    }

    @Test
    fun strictCountryRejectsMismatchedExitCountryTraceAndAllowsMatchingCountry() {
        val mismatchTracePort = startTraceHttpsTarget("ip=198.51.100.10\nloc=DE\n")
        val matchingTracePort = startTraceHttpsTarget("ip=198.51.100.20\nloc=US\n")

        val edgeSs = startTlsServer("h2")
        thread(start = true, isDaemon = true, name = "MockCountryCheckEdge") {
            try {
                (edgeSs.accept() as SSLSocket).use { sock ->
                    sock.startHandshake()
                    val inp = DataInputStream(sock.inputStream)
                    val out = sock.outputStream
                    inp.readFully(ByteArray(24))
                    writeH2Frame(out, 0x04, 0x00, 0, ByteArray(0))
                    var streamCount = 0
                    val streamSocks = java.util.concurrent.ConcurrentHashMap<Int, Socket>()
                    while (!sock.isClosed) {
                        val (type, flags, sidPayload) = readH2Frame(inp)
                        val (sid, payload) = sidPayload
                        when (type) {
                            0x04 -> if ((flags and 0x01) == 0) writeH2Frame(out, 0x04, 0x01, 0, ByteArray(0))
                            0x01 -> {
                                streamCount++
                                writeH2Frame(out, 0x01, 0x04, sid, byteArrayOf(0x88.toByte()))
                                val destPort = if (streamCount == 1) mismatchTracePort else matchingTracePort
                                val target = Socket("127.0.0.1", destPort)
                                streamSocks[sid] = target
                                closables.add(target)
                                thread(start = true, isDaemon = true) {
                                    val buf = ByteArray(4096)
                                    try {
                                        while (true) {
                                            val n = target.inputStream.read(buf)
                                            if (n < 0) break
                                            writeH2Frame(out, 0x00, 0x00, sid, buf.copyOfRange(0, n))
                                        }
                                    } catch (_: Exception) {
                                    } finally {
                                        runCatching { writeH2Frame(out, 0x00, 0x01, sid, ByteArray(0)) }
                                    }
                                }
                            }
                            0x00 -> {
                                if (payload.isNotEmpty()) {
                                    streamSocks[sid]?.outputStream?.apply { write(payload); flush() }
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }

        val tunnel = FirefoxVpnExitTunnel(
            token = "jwt",
            country = "US",
            binaryPath = null,
            workingDir = tempDir.absolutePath,
            strictCountrySelection = true
        )
        tunnel.setRunningForTest(true)
        val session = FirefoxVpnExitTunnel.H2ConnectSession(
            edgeHost = "127.0.0.1",
            edgePort = edgeSs.localPort,
            socksHost = "127.0.0.1",
            socksPort = 0,
            proxyPassProvider = { "jwt" },
            runningCheck = { true },
            directTcpWithoutSocks = true,
            edgeTrustManagersOverride = clientTrustManagers,
            probeTrustManagersOverride = clientTrustManagers
        )
        closables.add(AutoCloseable { session.close() })
        assertTrue(session.connect())

        val mismatchOutcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))
        assertNull("Mismatched loc=DE must be rejected when US is selected", mismatchOutcome.exitIp)
        assertTrue(
            "Failure reason should report country mismatch: ${mismatchOutcome.failureReason}",
            mismatchOutcome.failureReason.orEmpty().contains("mismatch", ignoreCase = true)
        )

        val matchOutcome = tunnel.verifyEdgeSessionConnectAndExitIp(session, listOf("1.1.1.1" to 443))
        assertEquals("198.51.100.20", matchOutcome.exitIp)
        assertEquals("US", matchOutcome.countryCode)
    }

    @Test
    fun transientProxyPassDiagnosticsAreRetriedButCredentialFailuresAreNot() {
        assertTrue(isTransientProxyPassDiagnostic("Firefox Account OAuth network I/O failed (SOCKS5 CONNECT to oauth.accounts.firefox.com:443 failed (rep=1))"))
        assertTrue(isTransientProxyPassDiagnostic("Firefox Account OAuth timed out"))
        assertTrue(isTransientProxyPassDiagnostic("Guardian ProxyPass connection could not be established"))
        assertTrue(isTransientProxyPassDiagnostic("Firefox Account OAuth DNS lookup failed"))
        assertFalse(isTransientProxyPassDiagnostic("Firefox Account OAuth rejected the saved Firefox Account session (HTTP 401)"))
        assertFalse(isTransientProxyPassDiagnostic("Guardian ProxyPass service error (HTTP 503)"))
        assertFalse(isTransientProxyPassDiagnostic(null))
        assertFalse(isTransientProxyPassDiagnostic(""))
    }
}
